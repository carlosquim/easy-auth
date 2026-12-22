# 02 — Tokens, Refresh Rotation, JWKS, and Store Adapters

**Status:** Draft Specification  
**Owning Packages:** `@easy-auth/core`, `@easy-auth/service`, `@easy-auth/sdk`  
**Related Invariants:** `SEC-008`..`SEC-015`, `SEC-022`

---

## 1. Two-Stage SPA Handoff (`SEC-008`)

To keep tokens out of browser history, `Referer` headers, and server access logs, `easy-auth` uses a strict two-stage handoff:

1. **Authorization Code Redirect:** After OIDC callback and optional backend validation succeed, `@easy-auth/service` generates a cryptographically random 256-bit single-use opaque `easy_code` (`60s` TTL) stored as a SHA-256 hash in `StoreAdapter`, then redirects the browser to:
   ```text
   ${redirect_uri}?code=${easy_code}&state=${spaState}
   ```
   - **`SEC-008`:** Access tokens and refresh tokens MUST NEVER appear in URL query strings or URL fragments.
2. **Code-for-Token Exchange (`POST /auth/token` or `POST /apps/:appId/auth/token`):**
   - SPA / client sends JSON `{ code, code_verifier, redirect_uri }`.
   - Service hashes `code`, atomically consumes the single-use code record (`consumeAuthCode`), verifies `redirect_uri` exact equality, and verifies `SHA256(code_verifier)` matches the stored `spaCodeChallenge` (constant-time).
   - On success, service mints a new **Refresh Token Family** + **Access JWT**:
     - Returns JSON:
       ```json
       {
         "accessToken": "<jwt>",
         "tokenType": "Bearer",
         "expiresIn": 600,
         "user": {
           "subject": "google:109283...",
           "provider": "google",
           "providerSub": "109283...",
           "appUserId": "usr_42",
           "email": "ada@acme.com",
           "name": "Ada Lovelace"
         }
       }
       ```
     - Sets the refresh token cookie (default `"cookie"` transport):
       `Set-Cookie: __Host-easy_auth_rt=<opaque>; HttpOnly; Secure; SameSite=Lax; Path=/auth; Max-Age=604800`
       *(In multi-app mode or custom base paths, cookie name/path scopes cleanly to the app path, dropping `__Host-` only when `Path` is non-root or in HTTP `localhost` dev mode.)*

---

## 2. Stateless Access Token (JWT) Specification (`SEC-009`, `SEC-010`)

### 2.1 Signing & Verification Rules

- **Supported Algorithms:**
  - **`EdDSA`** (Ed25519 — **default**, small signatures, fast verification, immune to RSA padding/key-size footguns).
  - **`RS256`** (optional, for environments requiring RSA).
- **Prohibited Algorithms (`SEC-009`):** Verification MUST explicitly allowlist only `["EdDSA"]` or `["RS256"]` per key; `alg: "none"` and symmetric HMAC algorithms (`HS256`, `HS384`, `HS512`) MUST ALWAYS be rejected.
- **TTL Bounds:** Default `600s` (10 minutes). Configuration MUST reject values `< 60s` or `> 900s` (15 minutes) so disabled users are bounded to a short revocation window.

### 2.2 JWT Header & Payload Schema

**Header:**
```json
{
  "alg": "EdDSA",
  "typ": "at+jwt",
  "kid": "app-a-2026-11-key-1"
}
```

**Payload Claims:**
```typescript
export interface AccessTokenClaims {
  /** Token issuer URL configured for this service/app */
  readonly iss: string;
  /** Canonical provider-scoped subject: `${provider}:${providerSub}` */
  readonly sub: `${"google" | "microsoft"}:${string}`;
  /** Target application ID — prevents cross-app token replay */
  readonly aud: string;
  readonly iat: number;
  readonly exp: number;
  /** Unique token ID (UUIDv4) */
  readonly jti: string;
  readonly provider: "google" | "microsoft";
  readonly provider_sub: string;
  /** Optional app-internal user ID returned by backend validation */
  readonly app_user_id?: string;
  readonly email?: string;
  readonly name?: string;
  /** Strictly namespaced claims returned by backend validation (never top-level) */
  readonly app_claims?: Record<string, string | number | boolean>;
}
```

- **`SEC-010` (Reserved Claim Isolation):** Claims returned by backend validation (`UserValidator`) MUST ONLY be placed inside the nested `app_claims` object, validated to at most `16` keys and `2048` bytes serialized JSON, and MUST NEVER overwrite top-level JWT claims (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `provider`, `provider_sub`, `app_user_id`).
- **Offline Verification in `@easy-auth/sdk`:** Backend middleware fetches `GET /.well-known/jwks.json`, caches keys by `kid`, and strictly validates signature, `iss`, `aud === expectedAppId`, `exp`, and `nbf` (with `<= 30s` clock skew).

---

## 3. JWKS & Overlap Key Rotation (`SEC-011`)

- **Endpoint:** `GET /.well-known/jwks.json` (or `GET /apps/:appId/.well-known/jwks.json` in multi-app mode).
- **Response:** Standard RFC 7517 JWK Set containing **public keys only** (`kty`, `kid`, `use: "sig"`, `alg`, `crv`/`x` or `n`/`e`). Private key material MUST NEVER be exposed.
- **Cache Header:** `Cache-Control: public, max-age=300` (5 minutes).
- **Safe Rotation Procedure (`SEC-011`):**
  1. Add new keypair (`kid_new`) to `signingKeys` config as **verify-only** (published in JWKS, not yet active for signing).
  2. Wait at least `jwksCacheMaxAge` (`300s`) so SDK caches can pick up `kid_new`.
  3. Promote `kid_new` as the active signing key; keep `kid_old` published in JWKS.
  4. Retain `kid_old` in JWKS for at least `maxAccessTokenTTL + clockSkew` (`>= 960s`) before removing it.

---

## 4. Refresh Token Rotation & Reuse Detection (`SEC-012`..`SEC-015`)

### 4.1 Token & Family Model

- **Opaque Refresh Token:** 256-bit cryptographically random bytes encoded as `base64url`.
- **`SEC-012` (Hash-Only Persistence):** Refresh tokens MUST NEVER be stored in plaintext. Only `SHA-256(refreshToken)` is persisted in `StoreAdapter`.
- **Session Lifetimes (`SEC-015`):**
  - `idleTtlSeconds`: default `604800` (7 days), resets on each valid rotation.
  - `absoluteTtlSeconds`: default `2592000` (30 days), fixed from initial login; refresh MUST fail once `now >= absoluteExpiresAt`.

```typescript
export interface RefreshFamily {
  readonly familyId: string;
  readonly appId: string;
  readonly subject: `${"google" | "microsoft"}:${string}`;
  readonly provider: "google" | "microsoft";
  readonly providerSub: string;
  readonly currentTokenHash: string;
  readonly generation: number;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly absoluteExpiresAt: number;
  readonly revokedAt?: number;
  readonly revokedReason?: "logout" | "logout_all" | "reuse_detected" | "user_disabled" | "expired";
}
```

### 4.2 Rotation & Reuse Detection State Machine (`SEC-013`)

`POST /auth/refresh` (or `POST /apps/:appId/auth/refresh`):

1. **CSRF & Origin Enforcement (`SEC-014`):**
   - If using `"cookie"` transport:
     - Request MUST include a `Origin` (or fallback `Referer`) matching the app's strict `allowedOrigins` list. Wildcard `Access-Control-Allow-Origin: *` MUST NEVER be emitted with `Access-Control-Allow-Credentials: true`.
     - Request MUST include custom header `X-EasyAuth-CSRF: 1` (forces CORS preflight for cross-site XHR/fetch).
2. **Lookup by Token Hash:**
   - Compute `presentedHash = sha256(presentedToken)`.
   - Look up token history / family via `StoreAdapter`.
3. **Evaluate State:**
   - **Not found:** Return `401 INVALID_REFRESH_TOKEN` and clear cookie.
   - **Family already revoked (`revokedAt != null`):** Return `401 SESSION_REVOKED` and clear cookie.
   - **Idle or Absolute TTL expired:** Mark family revoked (`"expired"`), clear cookie, return `401 SESSION_EXPIRED`.
   - **`presentedHash !== family.currentTokenHash` (matches a previously rotated generation in this family):**
     - **REUSE DETECTED (`SEC-013`)!**
     - Atomically revoke the entire `familyId` (`revokedReason: "reuse_detected"`).
     - Emit a `WARN`/`ERROR` structured security audit event (`event: "refresh_reuse_detected"`, `familyId`, `appId`, `subject`).
     - Clear cookie and return `401 TOKEN_REUSE_DETECTED`.
   - **`presentedHash === family.currentTokenHash` (Valid):**
     - If backend validation is enabled for this app, invoke `UserValidator` with `event: "refresh"` (fail-closed; if `enabled === false`, revoke family with `"user_disabled"` and return `403 USER_DISABLED`; if validation errors, return `503 VALIDATION_UNAVAILABLE` without rotating).
     - Generate `newToken` + `newTokenHash` and call `rotateRefreshToken` with **atomic Compare-And-Swap (CAS)** on `(familyId, expectedCurrentHash)`.
     - If CAS fails due to a concurrent race: re-read family state and fail closed (`401 TOKEN_REUSE_DETECTED` or `409 CONCURRENT_REFRESH`, revoking family if replay occurred).
     - Mint fresh Access JWT and set new refresh cookie.

### 4.3 Non-Browser Transport Opt-In

- Default: `refreshTransport: "cookie"`.
- Non-browser/mobile/CLI apps MAY explicitly opt in to `refreshTransport: "body"`, where `refreshToken` is returned in JSON and sent in the `POST /auth/refresh` JSON body. Even in `"body"` mode, rotation, SHA-256 hashing, and reuse detection remain identical.

### 4.4 Logout Endpoints

- **`POST /auth/logout`:** Validates CSRF/Origin (`SEC-014`), revokes the current refresh family (`revokedReason: "logout"`), clears refresh cookie, returns `204 No Content`.
- **`POST /auth/logout-all`:** Requires valid `Authorization: Bearer <accessToken>`, revokes **all** active refresh families for `(aud, sub)` (`revokedReason: "logout_all"`), clears cookie, returns `204 No Content`.

---

## 5. `StoreAdapter` Interface & Storage Backends

`@easy-auth/core` defines a single storage contract with atomic consumption and rotation primitives:

```typescript
export interface StoreAdapter {
  // OIDC transactions (10 min TTL)
  saveOidcTransaction(tx: OidcTransaction): Promise<void>;
  consumeOidcTransaction(txHash: string, state: string): Promise<OidcTransaction | null>;

  // One-time SPA handoff codes (60s TTL)
  saveAuthCode(record: AuthCodeRecord): Promise<void>;
  consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null>;

  // Refresh token families & rotated hash history
  createRefreshFamily(family: RefreshFamily): Promise<void>;
  findFamilyByTokenHash(tokenHash: string): Promise<{
    family: RefreshFamily;
    isCurrent: boolean;
  } | null>;
  rotateRefreshToken(params: {
    familyId: string;
    expectedCurrentHash: string;
    newTokenHash: string;
    newExpiresAt: number;
    rotatedAt: number;
  }): Promise<"rotated" | "reuse_detected" | "revoked" | "not_found">;
  revokeFamily(familyId: string, reason: RefreshFamily["revokedReason"]): Promise<void>;
  revokeAllUserFamilies(appId: string, subject: string): Promise<number>;
}
```

### Supported Implementations

| Adapter | Target Use | Atomicity Mechanism |
| :--- | :--- | :--- |
| **`MemoryStoreAdapter`** | Local dev & unit/security tests | Single-process synchronous Map operations |
| **`RedisStoreAdapter`** | High-throughput stateless deployments | `GETDEL` for one-time codes/tx + atomic **Lua script** for `rotateRefreshToken` CAS & reuse detection |
| **`PostgresStoreAdapter`** | Deployments reusing existing Postgres | `DELETE ... RETURNING` for codes/tx + `BEGIN` / `SELECT ... FOR UPDATE` transaction for rotation |
| **`SqliteStoreAdapter`** | Single-node sidecar containers | `BEGIN IMMEDIATE` transaction for atomic consume & rotation |

- **Rotated Hash Retention:** `StoreAdapter` retains previous `tokenHash -> familyId` markers until `family.absoluteExpiresAt` so late replays of stolen rotated tokens are always caught and trigger family revocation.
