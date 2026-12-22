# 01 — OIDC Flows, Provider Hardening, and Identity Contract

**Status:** Draft Specification  
**Owning Packages:** `@easy-auth/core`, `@easy-auth/service`  
**Related Invariants:** `SEC-001`..`SEC-007`, `SEC-022`

---

## 1. Supported Identity Providers

`easy-auth` supports two OpenID Connect (OIDC) providers per application configuration:

1. **`google`** — Google Identity / Google Workspace (`https://accounts.google.com`)
2. **`microsoft`** — Microsoft Entra ID v2.0 (`https://login.microsoftonline.com/{tenant}/v2.0`)

An application MAY enable `google`, `microsoft`, or both. At least one provider MUST be enabled for an app to start or register.

---

## 2. Canonical Identity Contract (`SEC-004`)

Every successful OIDC callback produces a normalized `VerifiedIdentity` inside `@easy-auth/core`:

```typescript
export type OidcProvider = "google" | "microsoft";

export interface VerifiedIdentity {
  /** Strictly provider-scoped primary key: `${provider}:${providerSub}` */
  readonly canonicalSubject: `${OidcProvider}:${string}`;
  readonly provider: OidcProvider;
  /** Immutable upstream `sub` claim from the verified ID Token */
  readonly providerSub: string;
  /** Informational only; NEVER used to auto-link across providers */
  readonly email?: string;
  readonly emailVerified: boolean;
  readonly name?: string;
  readonly picture?: string;
  /** Microsoft Entra ID `tid` claim (present when provider === "microsoft") */
  readonly tenantId?: string;
  /** Google Workspace `hd` claim (present when provider === "google" & Workspace account) */
  readonly hostedDomain?: string;
  /** Safe allowlisted summary claims for audit logging / webhook forwarding */
  readonly rawClaimsSummary: {
    readonly iss: string;
    readonly aud: string;
    readonly iat?: number;
    readonly exp?: number;
  };
}
```

### Normative Identity Rules

- **`SEC-004` (Strict Provider Isolation):** `canonicalSubject` MUST ALWAYS be formatted as `${provider}:${providerSub}`. `easy-auth` MUST NEVER merge or link a `google:*` identity with a `microsoft:*` identity automatically, even when both carry an identical verified email address.
- **No Mutable Email Keys:** `email` MUST be treated strictly as profile metadata (or optional display/lookup hint for the app's own database), never as the OIDC primary key inside `easy-auth`.

---

## 3. OIDC Authorization Code Flow

All logins use the OIDC **Authorization Code Flow** with mandatory **PKCE (`S256`)**, `state`, `nonce`, and a browser-bound transaction cookie.

### 3.1 Sequence Overview

```text
Browser / SPA               @easy-auth/service              Google / Microsoft
     |                              |                               |
     |-- GET /auth/login ---------->|                               |
     |   (provider or Hosted UI,    |                               |
     |    redirect_uri,             |                               |
     |    code_challenge, state)    |                               |
     |                              |-- Validate redirect_uri       |
     |                              |-- Create txId, OIDC state,    |
     |                              |   nonce, pkce_verifier (S256) |
     |                              |-- Store tx record in Store    |
     |<-- 302 IdP Authorize URL ----|                               |
     |    + Set-Cookie: txCookie    |                               |
     |                                                              |
     |==================== User Authenticates =====================>|
     |                                                              |
     |<-- 302 /auth/callback?code=...&state=... --------------------|
     |                                                              |
     |-- GET /auth/callback ------->|                               |
     |   (with txCookie)            |-- Verify txCookie <-> state   |
     |                              |-- Consume tx record (1-time)  |
     |                              |-- Exchange code + pkce_verif >|
     |                              |<-- ID Token + Access Token ---|
     |                              |-- Verify ID Token sig/claims  |
     |                              |-- Run UserValidator (if on)   |
     |                              |-- Mint 1-time easy_code (60s) |
     |<-- 302 app redirect_uri -----|                               |
     |    ?code=easy_code&state=... |                               |
     |    (clear txCookie)          |                               |
```

### 3.2 Mandatory Protocol Controls

- **`SEC-001` (Mandatory PKCE `S256`):**
  - **Upstream (Service <-> Google/MS):** `@easy-auth/service` MUST generate a 256-bit random `code_verifier`, compute `S256` `code_challenge`, and send `code_challenge_method=S256` to Google/Microsoft.
  - **Downstream (SPA <-> Service):** When an app initiates login via `/auth/login`, `code_challenge` and `code_challenge_method=S256` MUST be required by default. Plain (`plain`) or missing challenges MUST be rejected with `400 INVALID_PKCE` (unless an app explicitly configures server-side confidential-client mode where client secret authenticates `/auth/token`).
- **`SEC-002` (Transaction Binding & Login CSRF Defense):**
  - Generate cryptographically random 256-bit `state`, `nonce`, and `txSecret`.
  - Store `{ txHash, appId, provider, state, nonce, upstreamCodeVerifier, redirectUri, spaCodeChallenge, spaState, expiresAt }` in `StoreAdapter` with a `600s` (10 min) TTL.
  - Bind `txSecret` in an `HttpOnly; Secure; SameSite=Lax; Path=/auth/callback` (or app-scoped callback path) cookie (`__Host-easy_auth_tx` when served on HTTPS root).
  - On `/auth/callback`, verify constant-time match of both `state` AND cookie `txSecret` hash, and atomically delete/consume the transaction record (`consumeOidcTransaction`) so callbacks can never be replayed.
- **`SEC-003` (Exact Redirect URI Allowlist):**
  - Each app MUST configure an explicit list of exact `redirectUris: string[]` (HTTPS required in production; `http://localhost:*` / `http://127.0.0.1:*` permitted only in explicit dev mode).
  - Matching MUST use exact string/canonical URL equality—NEVER prefix matching, regex wildcards, or `redirect_uri` host overrides.
  - Unmatched or missing `redirect_uri` MUST fail immediately with `400 INVALID_REDIRECT_URI` without redirecting the browser.

---

## 4. Provider-Specific Verification Rules

### 4.1 Google OIDC (`SEC-005`)

- **Discovery / JWKS:** Use OIDC discovery (`https://accounts.google.com/.well-known/openid-configuration`) with cached JWKS refresh and `kid` lookup.
- **Scopes requested:** `openid email profile` (configurable subset, `openid` mandatory).
- **Mandatory ID Token checks:**
  - Signature verified against Google's live JWKS (reject `none` and symmetric algorithms).
  - `iss` MUST be `"https://accounts.google.com"` or `"accounts.google.com"`.
  - `aud` MUST equal the app's configured `google.clientId` (and if `azp` is present with array `aud`, `azp === google.clientId`).
  - `nonce` MUST equal the stored transaction `nonce` (constant-time comparison).
  - `exp` and `iat` validated with bounded clock skew (`<= 60s`).
  - `email_verified` MUST be `true` by default (`requireVerifiedEmail: true`; cannot be disabled silently).
- **Google Workspace Domain Allowlist (Optional):**
  - If `google.allowedHostedDomains` is configured (e.g., `["acme.com"]`), the `hd` claim MUST be present and match an entry in the allowlist (case-insensitive exact match). Note: consumer `@gmail.com` accounts omit `hd` and are automatically rejected when `allowedHostedDomains` is non-empty.

### 4.2 Microsoft Entra ID v2.0 (`SEC-006`)

Microsoft Entra ID presents well-known multi-tenant and `nOAuth` pitfalls if misconfigured. `easy-auth` enforces explicit tenant policies:

```typescript
export type MicrosoftTenantPolicy =
  | { readonly mode: "single-tenant"; readonly tenantId: string }
  | { readonly mode: "multi-tenant-allowlist"; readonly allowedTenantIds: readonly string[] }
  | { readonly mode: "multi-tenant-any"; readonly allowUnverifiedEmails?: false };
```

- **Explicit Tenant Policy Required:** Configuration MUST explicitly specify one of the three modes above. Defaulting silently to `/common` without policy is forbidden.
- **Authority & Discovery:**
  - `single-tenant`: `https://login.microsoftonline.com/${tenantId}/v2.0/.well-known/openid-configuration`
  - `multi-tenant-allowlist` / `multi-tenant-any`: `https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration` (or `/organizations`), with strict post-token `tid` and `iss` validation.
- **Mandatory ID Token checks:**
  - `aud` MUST equal the app's configured `microsoft.clientId`.
  - `tid` MUST be present and valid UUID; MUST match `tenantId` (in `single-tenant`) or be in `allowedTenantIds` (in `multi-tenant-allowlist`).
  - `iss` MUST match `https://login.microsoftonline.com/${tid}/v2.0` exactly (never accept a mismatched `iss`/`tid` pair).
  - `nonce` MUST match the stored transaction `nonce`.
- **`nOAuth` Defense (`SEC-006`):**
  - Because `easy-auth` uses `microsoft:${sub}` (`sub` in Entra ID v2.0 is pairwise per app and immutable) and NEVER auto-links by email, mutable email claims cannot hijack accounts.
  - Additionally, when `email` is read for downstream metadata or backend validation, `easy-auth` checks Microsoft's `xms_edov` (Email Domain Owner Verified) / `email_verified` claims when present; if `requireVerifiedEmail: true` and the token indicates an unverified email (`xms_edov === false` or `email_verified === false`), `email` MUST be omitted or login rejected per app config (`unverifiedEmailPolicy: "reject" | "omit_email"`, default `"reject"`).

---

## 5. Login UI Modes & Routing

### 5.1 URL Routing (Single-App vs. Multi-App Mode)

| Mode | Hosted Login / Headless Redirect | OIDC Callback |
| :--- | :--- | :--- |
| **Single-App (Default)** | `GET /auth/login` | `GET /auth/callback` (or `/auth/callback/:provider`) |
| **Multi-App Registry** | `GET /apps/:appId/auth/login` | `GET /apps/:appId/auth/callback` |

### 5.2 Mode 1: Headless Direct Redirect

If `?provider=google` or `?provider=microsoft` is supplied on `/auth/login`:

1. Verify `provider` is enabled for the target app (`400 PROVIDER_NOT_ENABLED` otherwise).
2. Validate `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, and optional `state`.
3. Immediately set the transaction cookie and issue a `302` redirect to the upstream provider's authorization endpoint.

### 5.3 Mode 2: Customizable Hosted Login Page (`SEC-007`)

If `provider` is omitted on `GET /auth/login`:

1. Validate `redirect_uri`, `code_challenge`, `code_challenge_method=S256`, and optional `state` **before** rendering any login page.
2. Render a minimal, self-contained HTML page showing **only** the enabled provider buttons (`Continue with Google`, `Continue with Microsoft`), each submitting via a safe GET link or POST form carrying the validated parameters.
3. **Strict Theme Sandboxing (`SEC-007`):** Per-app branding supports ONLY validated structured fields:
   - `title` (plain text, max 80 chars, HTML-escaped)
   - `subtitle` (plain text, max 160 chars, HTML-escaped)
   - `logoUrl` (strictly validated `https:` URL, optional)
   - `primaryColor`, `backgroundColor` (strict regex `^#[0-9a-fA-F]{6}$`)
   - **Prohibited:** User-supplied raw HTML, raw `<style>` blocks, `javascript:`/`data:` URLs, or custom JavaScript.
4. **Mandatory Security Headers on Hosted Login Page:**
   - `Content-Security-Policy: default-src 'none'; style-src 'self' 'unsafe-inline'; img-src https:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` (prefer hashed/external `'self'` stylesheet where feasible).
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `Cache-Control: no-store`

---

## 6. Safe Error Handling (`SEC-022`)

- **On invalid `redirect_uri` or unknown `appId`:** Return JSON/HTML `400` directly from `@easy-auth/service`; NEVER redirect to an untrusted URL.
- **On upstream OIDC failure, user cancellation, or backend validation denial (after `redirect_uri` is verified):** Redirect to `${redirect_uri}?error=${errorCode}&state=${spaState}` using a small fixed enum of generic error codes (`access_denied`, `invalid_request`, `provider_error`, `user_disabled`, `validation_unavailable`, `server_error`).
- **Server Logs:** Log structured correlation metadata (`requestId`, `appId`, `provider`, `errorCode`) and NEVER log `client_secret`, `code_verifier`, `id_token`, `access_token`, or raw callback `code` values.
