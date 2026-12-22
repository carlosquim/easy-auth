import type { JSONWebKeySet } from "jose";

export type OidcProvider = "google" | "microsoft";

export type SigningAlgorithm = "EdDSA" | "RS256";

export type PrimitiveClaimValue = string | number | boolean;

/**
 * Verified identity principal extracted from an `easy-auth` Access JWT.
 * Directly assignable to `@easy-auth/rbac`'s `AuthPrincipal`.
 */
export interface AuthPrincipal {
  readonly subject: string;
  readonly provider: OidcProvider;
  readonly providerSub: string;
  readonly appId: string;
  readonly appUserId?: string | undefined;
  readonly email?: string | undefined;
  readonly name?: string | undefined;
  readonly appClaims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
  readonly jti?: string | undefined;
  readonly iat?: number | undefined;
  readonly exp?: number | undefined;
}

export interface PublicUserSummary {
  readonly subject: `${OidcProvider}:${string}`;
  readonly provider: OidcProvider;
  readonly providerSub: string;
  readonly appUserId?: string | undefined;
  readonly email?: string | undefined;
  readonly name?: string | undefined;
}

export interface TokenResponse {
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly expiresIn: number;
  readonly user: PublicUserSummary;
}

export interface ValidationHookResult {
  readonly enabled: boolean;
  readonly reason?: string | undefined;
}

export type PrincipalValidator = (principal: AuthPrincipal) => Promise<ValidationHookResult>;

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface JwtVerifierOptions {
  /** JWKS endpoint URL (e.g., `https://auth.example.com/.well-known/jwks.json`) */
  readonly jwksUri?: string | undefined;
  /** Optional static JWKS for pinned keys or offline tests */
  readonly localJwks?: JSONWebKeySet | undefined;
  /** Expected `iss` claim */
  readonly issuer: string;
  /** Expected `aud` claim (`appId`) */
  readonly audience: string;
  /** Allowed asymmetric JWS algorithms (defaults to `["EdDSA", "RS256"]`) */
  readonly algorithms?: readonly SigningAlgorithm[] | undefined;
  /** Require `typ: "at+jwt"` header (default true) */
  readonly requireAtJwtTyp?: boolean | undefined;
  /** Allowed clock skew in seconds (default 10, max 30) */
  readonly clockToleranceSeconds?: number | undefined;
  /** JWKS cache max age in ms (default 600_000 / 10 min) */
  readonly jwksCacheMaxAgeMs?: number | undefined;
  /** Cooldown in ms between unknown-`kid` refetches to mitigate key-flooding DDoS (default 30_000) */
  readonly jwksCooldownDurationMs?: number | undefined;
  /** JWKS HTTP request timeout in ms (default 5_000) */
  readonly jwksTimeoutMs?: number | undefined;
  /** Optional fail-closed per-request backend DB validation hook (SEC-016) */
  readonly validatePrincipal?: PrincipalValidator | undefined;
  /** Bounded TTL cache in ms for `validatePrincipal` (default 0 = disabled) */
  readonly validationCacheTtlMs?: number | undefined;
  readonly fetchImpl?: FetchLike | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

export interface JwtVerifier {
  verifyAccessToken(token: string): Promise<AuthPrincipal>;
  verifyAuthorizationHeader(authorizationHeader: string | undefined): Promise<AuthPrincipal>;
}

export type HeaderBag =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>;

export interface ValidationWebhookRequest {
  readonly event: "login" | "refresh";
  readonly appId: string;
  readonly requestId: string;
  readonly timestamp: number;
  readonly identity: {
    readonly canonicalSubject: `${OidcProvider}:${string}`;
    readonly provider: OidcProvider;
    readonly providerSub: string;
    readonly email?: string | undefined;
    readonly emailVerified: boolean;
    readonly name?: string | undefined;
    readonly tenantId?: string | undefined;
    readonly hostedDomain?: string | undefined;
  };
}

export interface WebhookVerificationOptions {
  readonly rawBody: string | Uint8Array;
  readonly headers: HeaderBag;
  readonly secret: string;
  readonly previousSecret?: string | undefined;
  readonly maxSkewSeconds?: number | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}
