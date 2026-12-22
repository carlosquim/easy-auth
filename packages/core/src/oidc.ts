import { createRemoteJWKSet, customFetch as joseCustomFetch, jwtVerify, type JWTPayload } from "jose";
import * as oauth from "oauth4webapi";
import { z } from "zod";
import { constantTimeEqual, isValidPkceChallengeSyntax, randomBase64Url, sha256Hex } from "./crypto.js";
import { EasyAuthError, isEasyAuthError, type CallbackErrorContext } from "./errors.js";
import type {
  AppConfig,
  AuditLogger,
  FetchLike,
  GoogleProviderConfig,
  MicrosoftProviderConfig,
  OidcProvider,
  OidcTransaction,
  StoreAdapter,
  VerifiedIdentity,
} from "./types.js";

const GOOGLE_ISSUER = "https://accounts.google.com";
const GOOGLE_ALLOWED_ISSUERS = new Set(["https://accounts.google.com", "accounts.google.com"]);
const MICROSOFT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OIDC_TX_TTL_SECONDS = 600;
const DISCOVERY_CACHE_TTL_MS = 3_600_000;

const microsoftCommonDiscoverySchema = z.object({
  issuer: z.literal("https://login.microsoftonline.com/{tenantid}/v2.0"),
  authorization_endpoint: z
    .string()
    .url()
    .refine((u) => u.startsWith("https://login.microsoftonline.com/"), "Invalid Microsoft authorization_endpoint"),
  token_endpoint: z
    .string()
    .url()
    .refine((u) => u.startsWith("https://login.microsoftonline.com/"), "Invalid Microsoft token_endpoint"),
  jwks_uri: z
    .string()
    .url()
    .refine((u) => u.startsWith("https://login.microsoftonline.com/"), "Invalid Microsoft jwks_uri"),
});

const tokenEndpointJsonSchema = z.object({
  access_token: z.string().optional(),
  id_token: z.string().min(1),
  token_type: z.string().optional(),
  expires_in: z.number().optional(),
});

interface CachedDiscovery {
  readonly as: oauth.AuthorizationServer;
  readonly expiresAtMs: number;
}

export interface CreateAuthUrlInput {
  readonly provider: OidcProvider;
  readonly upstreamRedirectUri: string;
  readonly appRedirectUri: string;
  readonly spaCodeChallenge?: string | undefined;
  readonly spaCodeChallengeMethod?: string | undefined;
  readonly spaState?: string | undefined;
}

export interface CreateAuthUrlResult {
  readonly authorizeUrl: string;
  readonly txSecret: string;
  readonly state: string;
  readonly expiresAt: number;
}

export interface HandleCallbackInput {
  readonly provider?: OidcProvider | undefined;
  readonly txSecret: string | undefined;
  readonly callbackParams: URLSearchParams;
}

export interface HandleCallbackResult {
  readonly tx: OidcTransaction;
  readonly identity: VerifiedIdentity;
}

export interface OidcEngineOptions {
  readonly fetchImpl?: FetchLike | undefined;
  readonly auditLogger?: AuditLogger | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

function withCallbackContext(err: EasyAuthError, ctx: CallbackErrorContext): EasyAuthError {
  return new EasyAuthError({
    code: err.code,
    httpStatus: err.httpStatus,
    publicMessage: err.publicMessage,
    oauthError: err.oauthError,
    callbackContext: ctx,
    cause: err.cause,
  });
}

function resolveScopes(configured: readonly string[] | undefined): string {
  const base = configured && configured.length > 0 ? [...configured] : ["openid", "email", "profile"];
  if (!base.includes("openid")) {
    base.unshift("openid");
  }
  return base.join(" ");
}

function getStringClaim(claims: JWTPayload, key: string): string | undefined {
  const val = claims[key];
  return typeof val === "string" && val.length > 0 ? val : undefined;
}

function getBooleanClaim(claims: JWTPayload, key: string): boolean | undefined {
  const val = claims[key];
  return typeof val === "boolean" ? val : undefined;
}

/**
 * Core OIDC orchestrator supporting Google and Microsoft Entra ID v2.0 with strict
 * PKCE (`S256`), transaction cookie binding, JWKS signature verification, and provider isolation.
 */
export class OidcClient {
  private readonly discoveryCache = new Map<string, CachedDiscovery>();
  private readonly jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
  private readonly fetchImpl: FetchLike;
  private readonly auditLogger?: AuditLogger | undefined;
  private readonly nowSeconds: () => number;

  public constructor(options: OidcEngineOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
    this.auditLogger = options.auditLogger;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  public async createAuthorizationUrl(
    appConfig: AppConfig,
    store: StoreAdapter,
    input: CreateAuthUrlInput,
  ): Promise<CreateAuthUrlResult> {
    const providerCfg = this.requireProviderConfig(appConfig, input.provider);

    // SEC-003: Exact redirect_uri match only (no wildcards or prefixes)
    if (!appConfig.redirectUris.includes(input.appRedirectUri)) {
      throw new EasyAuthError({
        code: "INVALID_REDIRECT_URI",
        httpStatus: 400,
        publicMessage: "The specified redirect_uri is not allowed for this application.",
      });
    }

    // SEC-001: Require SPA PKCE S256 by default
    const requireSpaPkce = appConfig.tokens.requireSpaPkce ?? true;
    if (requireSpaPkce) {
      if (
        input.spaCodeChallengeMethod !== "S256" ||
        input.spaCodeChallenge === undefined ||
        !isValidPkceChallengeSyntax(input.spaCodeChallenge)
      ) {
        throw new EasyAuthError({
          code: "INVALID_PKCE",
          httpStatus: 400,
          publicMessage: "A valid S256 code_challenge is required.",
        });
      }
    } else if (input.spaCodeChallenge !== undefined) {
      if (input.spaCodeChallengeMethod !== "S256" || !isValidPkceChallengeSyntax(input.spaCodeChallenge)) {
        throw new EasyAuthError({
          code: "INVALID_PKCE",
          httpStatus: 400,
          publicMessage: "Invalid PKCE code_challenge parameters.",
        });
      }
    }

    const as = await this.getAuthorizationServer(input.provider, providerCfg);
    if (as.authorization_endpoint === undefined) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 502,
        publicMessage: "Upstream OIDC provider missing authorization_endpoint.",
      });
    }

    // SEC-001 & SEC-002: Generate random state, nonce, upstream PKCE verifier, and txSecret
    const state = oauth.generateRandomState();
    const nonce = oauth.generateRandomNonce();
    const upstreamCodeVerifier = oauth.generateRandomCodeVerifier();
    const upstreamCodeChallenge = await oauth.calculatePKCECodeChallenge(upstreamCodeVerifier);
    const txSecret = randomBase64Url(32);
    const now = this.nowSeconds();
    const expiresAt = now + OIDC_TX_TTL_SECONDS;

    const tx: OidcTransaction = {
      txHash: sha256Hex(txSecret),
      appId: appConfig.appId,
      provider: input.provider,
      state,
      nonce,
      upstreamCodeVerifier,
      upstreamRedirectUri: input.upstreamRedirectUri,
      appRedirectUri: input.appRedirectUri,
      spaCodeChallenge: input.spaCodeChallenge,
      spaState: input.spaState,
      expiresAt,
    };
    await store.saveOidcTransaction(tx);

    const authorizeUrl = new URL(as.authorization_endpoint);
    authorizeUrl.searchParams.set("client_id", providerCfg.clientId);
    authorizeUrl.searchParams.set("redirect_uri", input.upstreamRedirectUri);
    authorizeUrl.searchParams.set("response_type", "code");
    authorizeUrl.searchParams.set("scope", resolveScopes(providerCfg.scopes));
    authorizeUrl.searchParams.set("state", state);
    authorizeUrl.searchParams.set("nonce", nonce);
    authorizeUrl.searchParams.set("code_challenge", upstreamCodeChallenge);
    authorizeUrl.searchParams.set("code_challenge_method", "S256");

    return {
      authorizeUrl: authorizeUrl.href,
      txSecret,
      state,
      expiresAt,
    };
  }

  public async handleCallback(
    appConfig: AppConfig,
    store: StoreAdapter,
    input: HandleCallbackInput,
  ): Promise<HandleCallbackResult> {
    if (input.txSecret === undefined || input.txSecret.length === 0) {
      throw new EasyAuthError({
        code: "INVALID_TRANSACTION",
        httpStatus: 400,
        publicMessage: "Missing authentication transaction cookie.",
      });
    }

    const callbackState = input.callbackParams.get("state");
    if (callbackState === null || callbackState.length === 0) {
      throw new EasyAuthError({
        code: "INVALID_TRANSACTION",
        httpStatus: 400,
        publicMessage: "Missing OIDC state parameter.",
      });
    }

    // SEC-002: Atomically consume transaction before inspecting error/code
    const tx = await store.consumeOidcTransaction(sha256Hex(input.txSecret), callbackState);
    if (tx === null || tx.appId !== appConfig.appId) {
      throw new EasyAuthError({
        code: "INVALID_TRANSACTION",
        httpStatus: 400,
        publicMessage: "Invalid or expired authentication transaction.",
      });
    }

    if (input.provider !== undefined && input.provider !== tx.provider) {
      throw new EasyAuthError({
        code: "INVALID_TRANSACTION",
        httpStatus: 400,
        publicMessage: "Authentication provider mismatch.",
      });
    }

    const callbackCtx: CallbackErrorContext = {
      appId: appConfig.appId,
      appRedirectUri: tx.appRedirectUri,
      spaState: tx.spaState,
    };

    try {
      const oauthError = input.callbackParams.get("error");
      if (oauthError !== null) {
        if (oauthError === "access_denied") {
          throw new EasyAuthError({
            code: "ACCESS_DENIED",
            httpStatus: 403,
            publicMessage: "Authentication was cancelled or denied by the user.",
            oauthError: "access_denied",
          });
        }
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Upstream identity provider returned an authentication error.",
          oauthError: "provider_error",
        });
      }

      const providerCfg = this.requireProviderConfig(appConfig, tx.provider);
      const as = await this.getAuthorizationServer(tx.provider, providerCfg);
      const client: oauth.Client = {
        client_id: providerCfg.clientId,
      };

      // Handle Microsoft /common RFC 9207 `iss` parameter cleanly when present
      let validationAs = as;
      const callbackIss = input.callbackParams.get("iss");
      if (
        tx.provider === "microsoft" &&
        appConfig.providers.microsoft?.tenantPolicy.mode !== "single-tenant" &&
        callbackIss !== null
      ) {
        validationAs = { ...as, issuer: callbackIss };
      }

      let validatedParams: URLSearchParams;
      try {
        validatedParams = oauth.validateAuthResponse(validationAs, client, input.callbackParams, tx.state);
      } catch (cause) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 400,
          publicMessage: "Invalid OIDC callback parameters.",
          oauthError: "invalid_request",
          cause,
        });
      }

      let tokenResponse: Response;
      try {
        tokenResponse = await oauth.authorizationCodeGrantRequest(
          as,
          client,
          oauth.ClientSecretPost(providerCfg.clientSecret),
          validatedParams,
          tx.upstreamRedirectUri,
          tx.upstreamCodeVerifier,
          {
            [oauth.customFetch]: (url, options) => this.callOauthFetch(url, options),
          },
        );
      } catch (cause) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Failed to exchange authorization code with identity provider.",
          oauthError: "provider_error",
          cause,
        });
      }

      if (!tokenResponse.ok) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Identity provider rejected authorization code exchange.",
          oauthError: "provider_error",
        });
      }

      let rawTokenJson: unknown;
      try {
        rawTokenJson = await tokenResponse.json();
      } catch (cause) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Identity provider returned malformed JSON.",
          oauthError: "provider_error",
          cause,
        });
      }

      const parsedToken = tokenEndpointJsonSchema.safeParse(rawTokenJson);
      if (!parsedToken.success) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Identity provider token response lacked a valid id_token.",
          oauthError: "provider_error",
          cause: parsedToken.error,
        });
      }

      if (as.jwks_uri === undefined) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Identity provider metadata missing jwks_uri.",
          oauthError: "provider_error",
        });
      }

      const claims = await this.verifyIdTokenSignature(parsedToken.data.id_token, as.jwks_uri, providerCfg.clientId);
      const identity =
        tx.provider === "google"
          ? this.validateGoogleClaims(claims, appConfig.providers.google!, tx.nonce)
          : this.validateMicrosoftClaims(claims, appConfig.providers.microsoft!, tx.nonce, callbackIss);

      return { tx, identity };
    } catch (err) {
      if (isEasyAuthError(err)) {
        throw withCallbackContext(err, callbackCtx);
      }
      throw new EasyAuthError({
        code: "INTERNAL_ERROR",
        httpStatus: 500,
        publicMessage: "Authentication processing failed.",
        oauthError: "server_error",
        callbackContext: callbackCtx,
        cause: err,
      });
    }
  }

  private requireProviderConfig(
    appConfig: AppConfig,
    provider: OidcProvider,
  ): GoogleProviderConfig | MicrosoftProviderConfig {
    const cfg = appConfig.providers[provider];
    if (cfg === undefined) {
      throw new EasyAuthError({
        code: "PROVIDER_NOT_ENABLED",
        httpStatus: 400,
        publicMessage: `Provider "${provider}" is not enabled for this application.`,
      });
    }
    return cfg;
  }

  private async getAuthorizationServer(
    provider: OidcProvider,
    providerCfg: GoogleProviderConfig | MicrosoftProviderConfig,
  ): Promise<oauth.AuthorizationServer> {
    const issuerUrl = this.getDiscoveryIssuerUrl(provider, providerCfg);
    const cacheKey = issuerUrl.href;
    const cached = this.discoveryCache.get(cacheKey);
    const nowMs = Date.now();
    if (cached !== undefined && cached.expiresAtMs > nowMs) {
      return cached.as;
    }

    let response: Response;
    try {
      response = await oauth.discoveryRequest(issuerUrl, {
        [oauth.customFetch]: (url, options) => this.callOauthFetch(url, options),
      });
    } catch (cause) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 502,
        publicMessage: "Failed to fetch OIDC discovery metadata.",
        oauthError: "provider_error",
        cause,
      });
    }

    let as: oauth.AuthorizationServer;
    if (provider === "microsoft" && (providerCfg as MicrosoftProviderConfig).tenantPolicy.mode !== "single-tenant") {
      if (!response.ok) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Microsoft OIDC discovery endpoint returned an error.",
          oauthError: "provider_error",
        });
      }
      const rawJson: unknown = await response.json();
      const parsed = microsoftCommonDiscoverySchema.safeParse(rawJson);
      if (!parsed.success) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Microsoft OIDC discovery metadata failed validation.",
          oauthError: "provider_error",
          cause: parsed.error,
        });
      }
      as = parsed.data as oauth.AuthorizationServer;
    } else {
      try {
        as = await oauth.processDiscoveryResponse(issuerUrl, response);
      } catch (cause) {
        throw new EasyAuthError({
          code: "PROVIDER_ERROR",
          httpStatus: 502,
          publicMessage: "Invalid OIDC discovery response from provider.",
          oauthError: "provider_error",
          cause,
        });
      }
    }

    this.discoveryCache.set(cacheKey, {
      as,
      expiresAtMs: nowMs + DISCOVERY_CACHE_TTL_MS,
    });
    return as;
  }

  private callOauthFetch<
    Method extends string,
    BodyType extends NonNullable<RequestInit["body"]> | undefined,
  >(
    url: string,
    options: oauth.CustomFetchOptions<Method, BodyType>,
  ): Promise<Response> {
    const init: RequestInit = {
      method: options.method,
      headers: options.headers,
      redirect: options.redirect,
    };
    if (options.body !== undefined) {
      init.body = options.body;
    }
    if (options.signal !== undefined) {
      init.signal = options.signal;
    }
    return this.fetchImpl(url, init);
  }

  private getDiscoveryIssuerUrl(
    provider: OidcProvider,
    providerCfg: GoogleProviderConfig | MicrosoftProviderConfig,
  ): URL {
    if (provider === "google") {
      return new URL(GOOGLE_ISSUER);
    }
    const msCfg = providerCfg as MicrosoftProviderConfig;
    if (msCfg.tenantPolicy.mode === "single-tenant") {
      return new URL(`https://login.microsoftonline.com/${msCfg.tenantPolicy.tenantId}/v2.0`);
    }
    return new URL("https://login.microsoftonline.com/common/v2.0");
  }

  private getRemoteJwks(jwksUri: string): ReturnType<typeof createRemoteJWKSet> {
    let resolver = this.jwksCache.get(jwksUri);
    if (resolver === undefined) {
      resolver = createRemoteJWKSet(new URL(jwksUri), {
        timeoutDuration: 5000,
        [joseCustomFetch]: (url, options) => this.fetchImpl(url, options),
      });
      this.jwksCache.set(jwksUri, resolver);
    }
    return resolver;
  }

  private async verifyIdTokenSignature(
    idToken: string,
    jwksUri: string,
    expectedClientId: string,
  ): Promise<JWTPayload> {
    const remoteJwks = this.getRemoteJwks(jwksUri);
    let payload: JWTPayload;
    try {
      const verified = await jwtVerify(idToken, remoteJwks, {
        algorithms: ["RS256", "EdDSA", "ES256"],
        audience: expectedClientId,
        clockTolerance: 30,
        currentDate: new Date(this.nowSeconds() * 1000),
      });
      payload = verified.payload;
    } catch (cause) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "ID token signature or expiration verification failed.",
        oauthError: "provider_error",
        cause,
      });
    }

    // Verify `azp` whenever present, and require `azp === expectedClientId` when `aud` has multiple values
    const azp = getStringClaim(payload, "azp");
    if (azp !== undefined && azp !== expectedClientId) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "ID token azp claim did not match clientId.",
        oauthError: "provider_error",
      });
    }
    if (Array.isArray(payload.aud) && payload.aud.length > 1 && azp !== expectedClientId) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "Multi-audience ID token missing matching azp claim.",
        oauthError: "provider_error",
      });
    }

    return payload;
  }

  private validateSharedIdTokenClaims(claims: JWTPayload, expectedNonce: string): string {
    const sub = getStringClaim(claims, "sub");
    if (sub === undefined) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "ID token missing sub claim.",
        oauthError: "provider_error",
      });
    }

    const nonce = getStringClaim(claims, "nonce");
    if (nonce === undefined || !constantTimeEqual(nonce, expectedNonce)) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "ID token nonce verification failed.",
        oauthError: "provider_error",
      });
    }

    return sub;
  }

  /** Strict Google OIDC validation (SEC-004, SEC-005). */
  private validateGoogleClaims(
    claims: JWTPayload,
    cfg: GoogleProviderConfig,
    expectedNonce: string,
  ): VerifiedIdentity {
    const sub = this.validateSharedIdTokenClaims(claims, expectedNonce);
    const iss = getStringClaim(claims, "iss");
    if (iss === undefined || !GOOGLE_ALLOWED_ISSUERS.has(iss)) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "Unexpected Google ID token issuer.",
        oauthError: "provider_error",
      });
    }

    const email = getStringClaim(claims, "email");
    const emailVerified = getBooleanClaim(claims, "email_verified") === true;
    const requireVerifiedEmail = cfg.requireVerifiedEmail ?? true;

    if (requireVerifiedEmail && !emailVerified) {
      throw new EasyAuthError({
        code: "ACCESS_DENIED",
        httpStatus: 403,
        publicMessage: "Google account email is not verified.",
        oauthError: "access_denied",
      });
    }

    const hostedDomain = getStringClaim(claims, "hd")?.toLowerCase();
    if (cfg.allowedHostedDomains !== undefined && cfg.allowedHostedDomains.length > 0) {
      if (hostedDomain === undefined || !cfg.allowedHostedDomains.includes(hostedDomain)) {
        throw new EasyAuthError({
          code: "ACCESS_DENIED",
          httpStatus: 403,
          publicMessage: "Google Workspace domain is not permitted.",
          oauthError: "access_denied",
        });
      }
    }

    return {
      canonicalSubject: `google:${sub}`,
      provider: "google",
      providerSub: sub,
      email,
      emailVerified,
      name: getStringClaim(claims, "name"),
      picture: getStringClaim(claims, "picture"),
      hostedDomain,
      rawClaimsSummary: {
        iss,
        aud: cfg.clientId,
        iat: typeof claims.iat === "number" ? claims.iat : undefined,
        exp: typeof claims.exp === "number" ? claims.exp : undefined,
      },
    };
  }

  /** Strict Microsoft Entra ID tenant & nOAuth validation (SEC-004, SEC-006). */
  private validateMicrosoftClaims(
    claims: JWTPayload,
    cfg: MicrosoftProviderConfig,
    expectedNonce: string,
    callbackIss: string | null,
  ): VerifiedIdentity {
    const sub = this.validateSharedIdTokenClaims(claims, expectedNonce);
    const tid = getStringClaim(claims, "tid");
    if (tid === undefined || !MICROSOFT_UUID_RE.test(tid)) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "Microsoft ID token missing valid tenant ID (tid).",
        oauthError: "provider_error",
      });
    }

    const normalizedTid = tid.toLowerCase();
    if (cfg.tenantPolicy.mode === "single-tenant") {
      if (normalizedTid !== cfg.tenantPolicy.tenantId.toLowerCase()) {
        throw new EasyAuthError({
          code: "ACCESS_DENIED",
          httpStatus: 403,
          publicMessage: "Microsoft tenant is not permitted for this application.",
          oauthError: "access_denied",
        });
      }
    } else if (cfg.tenantPolicy.mode === "multi-tenant-allowlist") {
      const allowed = cfg.tenantPolicy.allowedTenantIds.some((t) => t.toLowerCase() === normalizedTid);
      if (!allowed) {
        throw new EasyAuthError({
          code: "ACCESS_DENIED",
          httpStatus: 403,
          publicMessage: "Microsoft tenant is not permitted for this application.",
          oauthError: "access_denied",
        });
      }
    }

    const expectedIss = `https://login.microsoftonline.com/${tid}/v2.0`;
    const iss = getStringClaim(claims, "iss");
    if (iss === undefined || iss.toLowerCase() !== expectedIss.toLowerCase()) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "Microsoft ID token issuer did not match tenant ID.",
        oauthError: "provider_error",
      });
    }

    if (callbackIss !== null && callbackIss.toLowerCase() !== iss.toLowerCase()) {
      throw new EasyAuthError({
        code: "PROVIDER_ERROR",
        httpStatus: 401,
        publicMessage: "Callback issuer did not match verified ID token issuer.",
        oauthError: "provider_error",
      });
    }

    // SEC-006: nOAuth defense — check `xms_edov` and `email_verified`, never trust unverified email
    let rawEmail = getStringClaim(claims, "email") ?? getStringClaim(claims, "preferred_username");
    const xmsEdov = getBooleanClaim(claims, "xms_edov");
    const emailVerifiedClaim = getBooleanClaim(claims, "email_verified");
    const explicitlyUnverified = xmsEdov === false || emailVerifiedClaim === false;
    const emailVerified = !explicitlyUnverified && (xmsEdov === true || emailVerifiedClaim === true);
    const requireVerifiedEmail = cfg.requireVerifiedEmail ?? true;
    const unverifiedPolicy = cfg.unverifiedEmailPolicy ?? "reject";

    if (requireVerifiedEmail && rawEmail !== undefined && !emailVerified) {
      if (unverifiedPolicy === "reject") {
        this.auditLogger?.log({
          severity: "warn",
          event: "microsoft_unverified_email_rejected",
          provider: "microsoft",
          subject: `microsoft:${sub}`,
          timestamp: this.nowSeconds(),
        });
        throw new EasyAuthError({
          code: "ACCESS_DENIED",
          httpStatus: 403,
          publicMessage: "Microsoft account email could not be verified as domain-owned.",
          oauthError: "access_denied",
        });
      }
      rawEmail = undefined;
    }

    return {
      canonicalSubject: `microsoft:${sub}`,
      provider: "microsoft",
      providerSub: sub,
      email: rawEmail,
      emailVerified,
      name: getStringClaim(claims, "name"),
      tenantId: tid,
      rawClaimsSummary: {
        iss,
        aud: cfg.clientId,
        iat: typeof claims.iat === "number" ? claims.iat : undefined,
        exp: typeof claims.exp === "number" ? claims.exp : undefined,
      },
    };
  }
}
