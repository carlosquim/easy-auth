import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { exportJWK, exportPKCS8, exportSPKI, SignJWT, type JWK } from "jose";
import { computePkceChallengeS256 } from "../../src/crypto.js";
import type { AppConfig, AuditEvent, AuditLogger, FetchLike, OidcProvider } from "../../src/types.js";

export interface GeneratedKeyPair {
  readonly privatePem: string;
  readonly publicPem: string;
  readonly privateKey: KeyObject;
  readonly publicJwk: JWK;
}

export async function generateEd25519Key(kid: string): Promise<GeneratedKeyPair> {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const jwk = await exportJWK(publicKey);
  return {
    privatePem,
    publicPem,
    privateKey,
    publicJwk: { ...jwk, kid, alg: "EdDSA", use: "sig" },
  };
}

export async function generateRsaKey(kid: string): Promise<GeneratedKeyPair> {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const jwk = await exportJWK(publicKey);
  return {
    privatePem,
    publicPem,
    privateKey,
    publicJwk: { ...jwk, kid, alg: "RS256", use: "sig" },
  };
}

export class MemoryAuditLogger implements AuditLogger {
  public readonly events: AuditEvent[] = [];

  public log(event: AuditEvent): void {
    this.events.push(event);
  }
}

export interface MockIdTokenOverride {
  readonly claims?: Record<string, unknown> | undefined;
  readonly alg?: string | undefined;
  readonly rawJwt?: string | undefined;
}

export interface MockIdpController {
  readonly fetchImpl: FetchLike;
  readonly issuedCodes: Map<string, { provider: OidcProvider; nonce: string; codeChallenge: string; redirectUri: string }>;
  nextIdTokenOverride?: MockIdTokenOverride | undefined;
  issueMockCode(params: {
    provider: OidcProvider;
    authorizeUrl: string;
  }): string;
}

/**
 * Deterministic offline OIDC IdP simulator for Google & Microsoft Entra ID v2.0.
 * Zero network calls are performed.
 */
export async function createMockIdp(options: {
  readonly tenantId?: string;
  readonly googleClientId?: string;
  readonly microsoftClientId?: string;
  readonly nowSeconds?: () => number;
} = {}): Promise<MockIdpController> {
  const rsa = await generateRsaKey("mock-idp-rsa-1");
  const tenantId = options.tenantId ?? "11111111-1111-1111-1111-111111111111";
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const issuedCodes = new Map<
    string,
    { provider: OidcProvider; nonce: string; codeChallenge: string; redirectUri: string }
  >();
  let codeSeq = 0;

  const controller: MockIdpController = {
    issuedCodes,
    issueMockCode({ provider, authorizeUrl }) {
      const parsed = new URL(authorizeUrl);
      const nonce = parsed.searchParams.get("nonce") ?? "";
      const codeChallenge = parsed.searchParams.get("code_challenge") ?? "";
      const redirectUri = parsed.searchParams.get("redirect_uri") ?? "";
      if (parsed.searchParams.get("code_challenge_method") !== "S256" || codeChallenge.length === 0) {
        throw new Error("Mock IdP expected S256 PKCE code_challenge");
      }
      codeSeq += 1;
      const code = `mock-auth-code-${provider}-${codeSeq}`;
      issuedCodes.set(code, { provider, nonce, codeChallenge, redirectUri });
      return code;
    },
    async fetchImpl(input, init) {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;

      if (url === "https://accounts.google.com/.well-known/openid-configuration") {
        return Response.json({
          issuer: "https://accounts.google.com",
          authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
          token_endpoint: "https://oauth2.googleapis.com/token",
          jwks_uri: "https://www.googleapis.com/oauth2/v3/certs",
        });
      }

      if (url === `https://login.microsoftonline.com/${tenantId}/v2.0/.well-known/openid-configuration`) {
        return Response.json({
          issuer: `https://login.microsoftonline.com/${tenantId}/v2.0`,
          authorization_endpoint: `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/authorize`,
          token_endpoint: `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`,
          jwks_uri: `https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys`,
        });
      }

      if (url === "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration") {
        return Response.json({
          issuer: "https://login.microsoftonline.com/{tenantid}/v2.0",
          authorization_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
          token_endpoint: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
          jwks_uri: "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        });
      }

      if (
        url === "https://www.googleapis.com/oauth2/v3/certs" ||
        url === `https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys` ||
        url === "https://login.microsoftonline.com/common/discovery/v2.0/keys"
      ) {
        return Response.json({ keys: [rsa.publicJwk] });
      }

      if (
        url === "https://oauth2.googleapis.com/token" ||
        url === `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token` ||
        url === "https://login.microsoftonline.com/common/oauth2/v2.0/token"
      ) {
        const rawBody = typeof init?.body === "string" ? init.body : String(init?.body ?? "");
        const params = new URLSearchParams(rawBody);
        const code = params.get("code") ?? "";
        const verifier = params.get("code_verifier") ?? "";
        const redirectUri = params.get("redirect_uri") ?? "";
        const record = issuedCodes.get(code);
        if (record === undefined) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }
        issuedCodes.delete(code);

        if (record.redirectUri !== redirectUri || computePkceChallengeS256(verifier) !== record.codeChallenge) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }

        const now = nowSeconds();
        const override = controller.nextIdTokenOverride;
        controller.nextIdTokenOverride = undefined;

        if (override?.rawJwt !== undefined) {
          return Response.json({
            access_token: "upstream-access-token",
            token_type: "Bearer",
            expires_in: 3600,
            id_token: override.rawJwt,
          });
        }

        const baseClaims: Record<string, unknown> =
          record.provider === "google"
            ? {
                iss: "https://accounts.google.com",
                aud: options.googleClientId ?? "google-client-id",
                sub: "google-sub-123",
                email: "ada@acme.com",
                email_verified: true,
                hd: "acme.com",
                name: "Ada Lovelace",
                nonce: record.nonce,
                iat: now,
                exp: now + 300,
              }
            : {
                iss: `https://login.microsoftonline.com/${tenantId}/v2.0`,
                aud: options.microsoftClientId ?? "ms-client-id",
                sub: "ms-sub-456",
                tid: tenantId,
                email: "ada@acme.com",
                xms_edov: true,
                name: "Ada Lovelace",
                nonce: record.nonce,
                iat: now,
                exp: now + 300,
              };

        const merged = { ...baseClaims, ...(override?.claims ?? {}) };
        const idToken = await new SignJWT(merged)
          .setProtectedHeader({ alg: override?.alg ?? "RS256", kid: rsa.publicJwk.kid! })
          .sign(rsa.privateKey);

        return Response.json({
          access_token: "upstream-access-token",
          token_type: "Bearer",
          expires_in: 3600,
          id_token: idToken,
        });
      }

      throw new Error(`Unexpected mock IdP URL: ${url}`);
    },
  };

  return controller;
}

export async function createBaseAppConfig(overrides: Partial<AppConfig> = {}): Promise<{
  readonly config: AppConfig;
  readonly signingKey: GeneratedKeyPair;
}> {
  const signingKey = await generateEd25519Key("app-ed-1");
  const base: AppConfig = {
    appId: "app-one",
    issuer: "https://auth.app-one.example",
    redirectUris: ["https://app-one.example/callback"],
    allowedOrigins: ["https://app-one.example"],
    providers: {
      google: {
        clientId: "google-client-id",
        clientSecret: "google-client-secret-top-secret",
        requireVerifiedEmail: true,
        allowedHostedDomains: ["acme.com"],
      },
      microsoft: {
        clientId: "ms-client-id",
        clientSecret: "ms-client-secret-top-secret",
        tenantPolicy: {
          mode: "single-tenant",
          tenantId: "11111111-1111-1111-1111-111111111111",
        },
        requireVerifiedEmail: true,
      },
    },
    tokens: {
      accessTokenTtlSeconds: 600,
      refreshIdleTtlSeconds: 3600,
      refreshAbsoluteTtlSeconds: 86400,
      refreshTransport: "cookie",
      requireSpaPkce: true,
      signingKeys: [
        {
          kid: "app-ed-1",
          alg: "EdDSA",
          active: true,
          privateKey: signingKey.privatePem,
        },
      ],
    },
    validation: { mode: "disabled" },
    ...overrides,
  };
  return { config: base, signingKey };
}

export function createAlgNoneJwt(claims: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${header}.${payload}.`;
}

export { exportPKCS8, exportSPKI };
