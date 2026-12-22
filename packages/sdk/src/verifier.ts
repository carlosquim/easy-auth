import {
  createLocalJWKSet,
  createRemoteJWKSet,
  customFetch as joseCustomFetch,
  jwtVerify,
  type JWTPayload,
} from "jose";
import { EasyAuthSdkError } from "./errors.js";
import type {
  AuthPrincipal,
  JwtVerifier,
  JwtVerifierOptions,
  OidcProvider,
  PrimitiveClaimValue,
  SigningAlgorithm,
} from "./types.js";

const ALLOWED_ALGS = new Set<SigningAlgorithm>(["EdDSA", "RS256"]);
const PROTOTYPE_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_CACHE_ENTRIES = 10_000;

function extractSafeAppClaims(raw: unknown): Readonly<Record<string, PrimitiveClaimValue>> | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const out: Record<string, PrimitiveClaimValue> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (PROTOTYPE_KEYS.has(k)) {
      continue;
    }
    if (typeof v === "string" || (typeof v === "number" && Number.isFinite(v)) || typeof v === "boolean") {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseProvider(value: unknown): OidcProvider | null {
  return value === "google" || value === "microsoft" ? value : null;
}

function toAuthPrincipal(payload: JWTPayload, expectedAudience: string): AuthPrincipal {
  const provider = parseProvider(payload["provider"]);
  const providerSub = typeof payload["provider_sub"] === "string" ? payload["provider_sub"] : undefined;
  const sub = typeof payload.sub === "string" ? payload.sub : undefined;

  if (
    provider === null ||
    providerSub === undefined ||
    providerSub.length === 0 ||
    sub === undefined ||
    sub !== `${provider}:${providerSub}`
  ) {
    throw new EasyAuthSdkError({
      code: "INVALID_TOKEN",
      httpStatus: 401,
      publicMessage: "Invalid or malformed access token claims.",
    });
  }

  return {
    subject: sub,
    provider,
    providerSub,
    appId: expectedAudience,
    appUserId: typeof payload["app_user_id"] === "string" ? payload["app_user_id"] : undefined,
    email: typeof payload["email"] === "string" ? payload["email"] : undefined,
    name: typeof payload["name"] === "string" ? payload["name"] : undefined,
    appClaims: extractSafeAppClaims(payload["app_claims"]),
    jti: typeof payload.jti === "string" ? payload.jti : undefined,
    iat: typeof payload.iat === "number" ? payload.iat : undefined,
    exp: typeof payload.exp === "number" ? payload.exp : undefined,
  };
}

/** Extracts Bearer token from an HTTP Authorization header, returning null if missing or malformed. */
export function extractBearerToken(authorizationHeader: string | undefined): string | null {
  if (authorizationHeader === undefined) {
    return null;
  }
  const spaceIdx = authorizationHeader.indexOf(" ");
  if (spaceIdx <= 0) {
    return null;
  }
  const scheme = authorizationHeader.slice(0, spaceIdx);
  if (scheme.toLowerCase() !== "bearer") {
    return null;
  }
  const token = authorizationHeader.slice(spaceIdx + 1).trim();
  return token.length > 0 ? token : null;
}

/**
 * Creates a singleton-cached JWT Access Token verifier (`EdDSA`/`RS256`) with unknown-`kid`
 * cooldown DDoS mitigation and optional fail-closed `validatePrincipal` hook (SEC-009, SEC-011, SEC-016).
 */
export function createJwtVerifier(options: JwtVerifierOptions): JwtVerifier {
  if (options.jwksUri === undefined && options.localJwks === undefined) {
    throw new EasyAuthSdkError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "Either jwksUri or localJwks must be configured.",
    });
  }

  const algorithms = options.algorithms ?? (["EdDSA", "RS256"] as const);
  if (algorithms.length === 0 || algorithms.some((alg) => !ALLOWED_ALGS.has(alg))) {
    throw new EasyAuthSdkError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "Only EdDSA and RS256 algorithms are permitted.",
    });
  }

  const clockTolerance = Math.min(Math.max(options.clockToleranceSeconds ?? 10, 0), 30);
  const requireAtJwtTyp = options.requireAtJwtTyp ?? true;
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const validationCacheTtlMs = Math.max(options.validationCacheTtlMs ?? 0, 0);

  const keyResolver =
    options.localJwks !== undefined
      ? createLocalJWKSet(options.localJwks)
      : createRemoteJWKSet(new URL(options.jwksUri!), {
          cacheMaxAge: options.jwksCacheMaxAgeMs ?? 600_000,
          cooldownDuration: options.jwksCooldownDurationMs ?? 30_000,
          timeoutDuration: options.jwksTimeoutMs ?? 5_000,
          ...(options.fetchImpl !== undefined
            ? { [joseCustomFetch]: (url: string, init: RequestInit) => options.fetchImpl!(url, init) }
            : {}),
        });

  const validationCache = new Map<string, { readonly expiresAtMs: number }>();

  const runPrincipalHook = async (principal: AuthPrincipal): Promise<void> => {
    const hook = options.validatePrincipal;
    if (hook === undefined) {
      return;
    }

    const nowMs = nowSeconds() * 1000;
    if (validationCacheTtlMs > 0) {
      const cached = validationCache.get(principal.subject);
      if (cached !== undefined && cached.expiresAtMs > nowMs) {
        return;
      }
      if (cached !== undefined) {
        validationCache.delete(principal.subject);
      }
    }

    let result: unknown;
    try {
      result = await hook(principal);
    } catch (cause) {
      validationCache.delete(principal.subject);
      throw new EasyAuthSdkError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation service is temporarily unavailable.",
        cause,
      });
    }

    if (
      result === null ||
      typeof result !== "object" ||
      typeof (result as { enabled?: unknown }).enabled !== "boolean"
    ) {
      validationCache.delete(principal.subject);
      throw new EasyAuthSdkError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation returned an invalid response.",
      });
    }

    if (!(result as { enabled: boolean }).enabled) {
      validationCache.delete(principal.subject);
      throw new EasyAuthSdkError({
        code: "USER_DISABLED",
        httpStatus: 403,
        publicMessage: "User account is disabled for this application.",
      });
    }

    if (validationCacheTtlMs > 0) {
      if (validationCache.size >= MAX_CACHE_ENTRIES) {
        const oldestKey = validationCache.keys().next().value;
        if (oldestKey !== undefined) {
          validationCache.delete(oldestKey);
        }
      }
      validationCache.set(principal.subject, { expiresAtMs: nowMs + validationCacheTtlMs });
    }
  };

  const verifyAccessToken = async (token: string): Promise<AuthPrincipal> => {
    if (typeof token !== "string" || token.length === 0) {
      throw new EasyAuthSdkError({
        code: "MISSING_TOKEN",
        httpStatus: 401,
        publicMessage: "Missing bearer access token.",
      });
    }

    let payload: JWTPayload;
    try {
      const verified = await jwtVerify(token, keyResolver, {
        algorithms: [...algorithms],
        issuer: options.issuer,
        audience: options.audience,
        ...(requireAtJwtTyp ? { typ: "at+jwt" } : {}),
        clockTolerance,
        currentDate: new Date(nowSeconds() * 1000),
      });
      payload = verified.payload;
    } catch (cause) {
      throw new EasyAuthSdkError({
        code: "INVALID_TOKEN",
        httpStatus: 401,
        publicMessage: "Invalid or expired access token.",
        cause,
      });
    }

    const principal = toAuthPrincipal(payload, options.audience);
    await runPrincipalHook(principal);
    return principal;
  };

  const verifyAuthorizationHeader = async (
    authorizationHeader: string | undefined,
  ): Promise<AuthPrincipal> => {
    const token = extractBearerToken(authorizationHeader);
    if (token === null) {
      throw new EasyAuthSdkError({
        code: "MISSING_TOKEN",
        httpStatus: 401,
        publicMessage: "Missing or malformed Authorization Bearer header.",
      });
    }
    return verifyAccessToken(token);
  };

  return {
    verifyAccessToken,
    verifyAuthorizationHeader,
  };
}
