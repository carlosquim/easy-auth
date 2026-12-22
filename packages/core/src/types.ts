import type { JWK } from "jose";

export type OidcProvider = "google" | "microsoft";

export type SigningAlgorithm = "EdDSA" | "RS256";

export type RefreshTransport = "cookie" | "body";

export type MicrosoftTenantPolicy =
  | { readonly mode: "single-tenant"; readonly tenantId: string }
  | { readonly mode: "multi-tenant-allowlist"; readonly allowedTenantIds: readonly string[] }
  | { readonly mode: "multi-tenant-any"; readonly allowUnverifiedEmails?: false | undefined };

export interface GoogleProviderConfig {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly requireVerifiedEmail?: boolean | undefined;
  readonly allowedHostedDomains?: readonly string[] | undefined;
  readonly scopes?: readonly string[] | undefined;
}

export interface MicrosoftProviderConfig {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly tenantPolicy: MicrosoftTenantPolicy;
  readonly requireVerifiedEmail?: boolean | undefined;
  readonly unverifiedEmailPolicy?: "reject" | "omit_email" | undefined;
  readonly scopes?: readonly string[] | undefined;
}

export interface SigningKeyConfig {
  readonly kid: string;
  readonly alg: SigningAlgorithm;
  /** True for the single active signing key; false for overlap/verify-only keys (SEC-011). */
  readonly active: boolean;
  /** PKCS#8 PEM private key or private JWK (required when active, optional for retired verify-only keys). */
  readonly privateKey?: string | JWK | undefined;
  /** SPKI PEM public key or public JWK (derived automatically if privateKey is provided). */
  readonly publicKey?: string | JWK | undefined;
}

export interface TokenConfig {
  /** Bounded between 60 and 900 seconds (default 600s, SEC-009). */
  readonly accessTokenTtlSeconds?: number | undefined;
  /** Sliding idle expiration for refresh token families (default 604800s / 7d). */
  readonly refreshIdleTtlSeconds?: number | undefined;
  /** Absolute maximum lifetime for a refresh token family (default 2592000s / 30d, SEC-015). */
  readonly refreshAbsoluteTtlSeconds?: number | undefined;
  /** Default "cookie"; "body" must be explicitly opted in. */
  readonly refreshTransport?: RefreshTransport | undefined;
  /** Require SPA PKCE S256 on /auth/login -> /auth/token (default true, SEC-001). */
  readonly requireSpaPkce?: boolean | undefined;
  readonly signingKeys: readonly SigningKeyConfig[];
}

export interface BrandingConfig {
  readonly title?: string | undefined;
  readonly subtitle?: string | undefined;
  readonly logoUrl?: string | undefined;
  readonly primaryColor?: string | undefined;
  readonly backgroundColor?: string | undefined;
}

/**
 * Canonical provider-scoped identity produced after OIDC ID token verification (SEC-004).
 */
export interface VerifiedIdentity {
  /** Strictly provider-scoped primary key: `${provider}:${providerSub}` */
  readonly canonicalSubject: `${OidcProvider}:${string}`;
  readonly provider: OidcProvider;
  /** Immutable upstream `sub` claim from the verified ID token */
  readonly providerSub: string;
  /** Informational only; NEVER used to auto-link across providers */
  readonly email?: string | undefined;
  readonly emailVerified: boolean;
  readonly name?: string | undefined;
  readonly picture?: string | undefined;
  /** Microsoft Entra ID `tid` claim (present when provider === "microsoft") */
  readonly tenantId?: string | undefined;
  /** Google Workspace `hd` claim (present when provider === "google" & Workspace account) */
  readonly hostedDomain?: string | undefined;
  /** Safe allowlisted summary claims for audit logging / webhook forwarding */
  readonly rawClaimsSummary: {
    readonly iss: string;
    readonly aud: string;
    readonly iat?: number | undefined;
    readonly exp?: number | undefined;
  };
}

export type PrimitiveClaimValue = string | number | boolean;

export interface UserValidationResult {
  readonly enabled: boolean;
  readonly appUserId?: string | undefined;
  readonly reason?: string | undefined;
  readonly claims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
}

export interface UserValidator {
  validate(params: {
    readonly event: "login" | "refresh";
    readonly appId: string;
    readonly identity: VerifiedIdentity;
    readonly requestId: string;
  }): Promise<UserValidationResult>;
}

export type ValidationConfig =
  | { readonly mode: "disabled" }
  | {
      readonly mode: "webhook";
      readonly url: string;
      readonly secret: string;
      readonly previousSecret?: string | undefined;
      readonly timeoutMs?: number | undefined;
      readonly maxRetries?: 0 | 1 | undefined;
      readonly blockPrivateIps?: boolean | undefined;
      readonly allowInsecureLocalHttp?: boolean | undefined;
    }
  | {
      readonly mode: "adapter";
      readonly validator: UserValidator;
      readonly timeoutMs?: number | undefined;
    };

export interface AppConfig {
  readonly appId: string;
  readonly issuer: string;
  readonly redirectUris: readonly string[];
  readonly allowedOrigins: readonly string[];
  /** Allows http://localhost and http://127.0.0.1 URLs strictly for local dev/tests. */
  readonly allowInsecureLocalDev?: boolean | undefined;
  readonly providers: {
    readonly google?: GoogleProviderConfig | undefined;
    readonly microsoft?: MicrosoftProviderConfig | undefined;
  };
  readonly tokens: TokenConfig;
  readonly branding?: BrandingConfig | undefined;
  readonly validation?: ValidationConfig | undefined;
}

export interface AppConfigProvider {
  getAppConfig(appId: string): Promise<AppConfig | null>;
}

export interface AccessTokenClaims {
  readonly iss: string;
  readonly sub: `${OidcProvider}:${string}`;
  readonly aud: string;
  readonly iat: number;
  readonly exp: number;
  readonly jti: string;
  readonly provider: OidcProvider;
  readonly provider_sub: string;
  readonly app_user_id?: string | undefined;
  readonly email?: string | undefined;
  readonly name?: string | undefined;
  readonly app_claims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
}

export interface PublicUserSummary {
  readonly subject: `${OidcProvider}:${string}`;
  readonly provider: OidcProvider;
  readonly providerSub: string;
  readonly appUserId?: string | undefined;
  readonly email?: string | undefined;
  readonly name?: string | undefined;
}

export interface OidcTransaction {
  readonly txHash: string;
  readonly appId: string;
  readonly provider: OidcProvider;
  readonly state: string;
  readonly nonce: string;
  readonly upstreamCodeVerifier: string;
  readonly upstreamRedirectUri: string;
  readonly appRedirectUri: string;
  readonly spaCodeChallenge?: string | undefined;
  readonly spaState?: string | undefined;
  readonly expiresAt: number;
}

export interface AuthCodeRecord {
  readonly codeHash: string;
  readonly appId: string;
  readonly appRedirectUri: string;
  readonly spaCodeChallenge?: string | undefined;
  readonly identity: VerifiedIdentity;
  readonly appUserId?: string | undefined;
  readonly appClaims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
  readonly expiresAt: number;
}

export type RefreshRevocationReason =
  | "logout"
  | "logout_all"
  | "reuse_detected"
  | "user_disabled"
  | "expired";

export interface RefreshFamily {
  readonly familyId: string;
  readonly appId: string;
  readonly subject: `${OidcProvider}:${string}`;
  readonly provider: OidcProvider;
  readonly providerSub: string;
  readonly identity: VerifiedIdentity;
  readonly appUserId?: string | undefined;
  readonly appClaims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
  readonly currentTokenHash: string;
  readonly generation: number;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly absoluteExpiresAt: number;
  readonly revokedAt?: number | undefined;
  readonly revokedReason?: RefreshRevocationReason | undefined;
}

export interface StoreAdapter {
  saveOidcTransaction(tx: OidcTransaction): Promise<void>;
  consumeOidcTransaction(txHash: string, state: string): Promise<OidcTransaction | null>;

  saveAuthCode(record: AuthCodeRecord): Promise<void>;
  consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null>;

  createRefreshFamily(family: RefreshFamily): Promise<void>;
  findFamilyByTokenHash(tokenHash: string): Promise<{
    readonly family: RefreshFamily;
    readonly isCurrent: boolean;
  } | null>;
  rotateRefreshToken(params: {
    readonly familyId: string;
    readonly expectedCurrentHash: string;
    readonly newTokenHash: string;
    readonly newExpiresAt: number;
    readonly rotatedAt: number;
    readonly appUserId?: string | undefined;
    readonly appClaims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
  }): Promise<"rotated" | "reuse_detected" | "revoked" | "not_found">;
  revokeFamily(familyId: string, reason: RefreshRevocationReason): Promise<void>;
  revokeAllUserFamilies(appId: string, subject: string): Promise<number>;
}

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

export interface ValidationWebhookResponse {
  readonly enabled: boolean;
  readonly appUserId?: string | undefined;
  readonly reason?: string | undefined;
  readonly claims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
}

export type AuditSeverity = "info" | "warn" | "error";

export interface AuditEvent {
  readonly severity: AuditSeverity;
  readonly event: string;
  readonly appId?: string | undefined;
  readonly provider?: OidcProvider | undefined;
  readonly subject?: string | undefined;
  readonly familyId?: string | undefined;
  readonly requestId?: string | undefined;
  readonly detail?: string | undefined;
  readonly timestamp: number;
}

export interface AuditLogger {
  log(event: AuditEvent): void;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
