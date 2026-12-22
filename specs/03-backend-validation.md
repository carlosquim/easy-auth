# 03 — Optional Backend User Validation ("Is User Enabled?")

**Status:** Draft Specification  
**Owning Packages:** `@easy-auth/core`, `@easy-auth/service`, `@easy-auth/sdk`  
**Related Invariants:** `SEC-010`, `SEC-016`, `SEC-017`, `SEC-018`, `SEC-022`

---

## 1. Purpose

OIDC proves *who* a user is (Google or Microsoft authenticated them), not whether the user is **currently permitted to access a specific application** (e.g., provisioned in the app's database, active subscription, not suspended or offboarded).

Because each webapp owns its own database and user schema, `easy-auth` provides an **optional, pluggable backend validation contract** per application.

---

## 2. Configuration Modes & Execution Points

Per-app `validation` configuration supports three modes:

1. **`disabled`** *(default)* — Any user passing OIDC + provider/tenant policies is allowed to log in and refresh.
2. **`webhook`** *(for `@easy-auth/service` sidecar / multi-app deployments)* — `@easy-auth/service` calls the app's configured HTTP endpoint over a signed request.
3. **`adapter`** *(for embedded `@easy-auth/core` usage)* — Calls an in-process TypeScript `UserValidator` function directly against the app's DB.

### When Validation Executes

When `validation.mode !== "disabled"`, validation executes at:

1. **Login (`/auth/callback`):** Runs **after** OIDC ID Token verification and **before** minting `easy_code` or creating a refresh family.
2. **Refresh Token Rotation (`/auth/refresh`):** Runs **before** rotating the refresh token and minting a new Access JWT, ensuring a disabled user loses access within one access token TTL (`5–15` minutes).
3. **Optional Per-Request SDK Hook (`@easy-auth/sdk`):** Applications requiring **immediate** (sub-second) revocation can attach `validatePrincipal` in their `@easy-auth/sdk` backend middleware, optionally backed by a short in-memory/Redis cache (e.g., `cacheTtlMs: 0` for strict per-request DB lookup, or `30_000` for bounded caching).

---

## 3. Fail-Closed Guarantee (`SEC-016`)

**Normative Rule (`SEC-016`):** Backend validation MUST **fail closed** in all error cases:

| Condition | Action on Login (`/auth/callback`) | Action on Refresh (`/auth/refresh`) |
| :--- | :--- | :--- |
| `{ enabled: true }` | Proceed; mint `easy_code` & session | Rotate token; mint new Access JWT |
| `{ enabled: false }` | Deny; redirect with `?error=user_disabled` (do not create session) | Revoke refresh family (`user_disabled`), clear cookie, return `403 USER_DISABLED` |
| Timeout (`> timeoutMs`) | Deny; redirect with `?error=validation_unavailable` | Do NOT rotate; return `503 VALIDATION_UNAVAILABLE` |
| Network / TLS / DNS / 5xx / 4xx error | Deny; redirect with `?error=validation_unavailable` | Do NOT rotate; return `503 VALIDATION_UNAVAILABLE` |
| Malformed JSON or missing boolean `enabled` | Deny; redirect with `?error=validation_unavailable` | Do NOT rotate; return `503 VALIDATION_UNAVAILABLE` |

> **Never fail open:** Network glitches or misconfigured webhook endpoints MUST NEVER silently allow an unverified login or refresh.

---

## 4. Webhook Wire Protocol (`SEC-017`, `SEC-018`)

### 4.1 Transport & Signing

- **Method:** `POST`
- **Transport:** `https://` MUST be enforced in production. `http://localhost` / `http://127.0.0.1` is permitted ONLY when `ALLOW_INSECURE_LOCAL_WEBHOOK=true` (development/testing only).
- **Outbound Headers:**
  - `Content-Type: application/json`
  - `X-EasyAuth-Timestamp`: Unix epoch seconds (string integer)
  - `X-EasyAuth-Request-Id`: UUIDv4 correlation ID
  - `X-EasyAuth-Signature`: `v1=<hex_hmac_sha256>`
- **Signature Computation:**
  ```text
  signingInput = `${timestamp}.${rawJsonBody}`
  signature    = "v1=" + HMAC_SHA256(webhookSecret, signingInput).toLowerCase("hex")
  ```

### 4.2 Request Payload Schema

```typescript
export interface ValidationWebhookRequest {
  readonly event: "login" | "refresh";
  readonly appId: string;
  readonly requestId: string;
  readonly timestamp: number;
  readonly identity: {
    readonly canonicalSubject: `${"google" | "microsoft"}:${string}`;
    readonly provider: "google" | "microsoft";
    readonly providerSub: string;
    readonly email?: string;
    readonly emailVerified: boolean;
    readonly name?: string;
    readonly tenantId?: string;
    readonly hostedDomain?: string;
  };
}
```

### 4.3 Response Payload Schema

Validated strictly with `zod` on receipt:

```typescript
export interface ValidationWebhookResponse {
  /** Must be strictly boolean `true` to allow access */
  readonly enabled: boolean;
  /** Optional app-internal user ID mapped into JWT `app_user_id` */
  readonly appUserId?: string;
  /** Optional safe machine-readable reason logged server-side (never echoed blindly) */
  readonly reason?: string;
  /** Optional flat primitive claims placed strictly under JWT `app_claims` */
  readonly claims?: Record<string, string | number | boolean>;
}
```

- **Claim Constraints (`SEC-010`):**
  - `appUserId`: max `128` chars.
  - `claims`: max `16` keys, key length `<= 64` chars (`^[a-zA-Z0-9_.-]+$`), primitive values only (`string | number | boolean`, no nested objects/arrays), total JSON-serialized size `<= 2048` bytes.
  - Any violation triggers strict schema rejection (fail-closed `503 VALIDATION_UNAVAILABLE`).

### 4.4 SDK Webhook Verifier (`@easy-auth/sdk`)

`@easy-auth/sdk` exports `verifyValidationWebhook({ rawBody, headers, secret, previousSecret?, maxSkewSeconds? })`:

1. Parses `X-EasyAuth-Timestamp` and rejects if `|now - timestamp| > maxSkewSeconds` (default `300s` — anti-replay).
2. Validates `X-EasyAuth-Signature` prefix `v1=`.
3. Computes expected HMAC-SHA256 over `${timestamp}.${rawBody}` using **constant-time comparison** (`crypto.timingSafeEqual`).
4. Supports dual-secret rotation (`secret` and optional `previousSecret`) so webhook secrets can be rotated with zero downtime.
5. Uses raw request body bytes/string (documented clearly for Express `express.raw()` / Fastify / Next.js usage) to avoid JSON re-serialization mismatches.

---

## 5. SSRF, Redirect, and Timeout Hardening (`SEC-018`)

- **Static Config Source:** The webhook URL MUST originate exclusively from trusted server configuration (`AppConfigProvider`). Request headers, query parameters, or OIDC claims MUST NEVER influence the target URL.
- **No Redirect Following:** Outbound webhook `fetch` MUST set `redirect: "error"` so a compromised or misconfigured endpoint cannot redirect `@easy-auth/service` to internal metadata services.
- **Timeout & Retry Budget:**
  - Default timeout: `3000ms` (configurable between `500ms` and `10000ms`).
  - **0 retries** on HTTP 4xx/5xx responses or `enabled: false`.
  - Optional `maxRetries: 1` ONLY on transient TCP/connection-reset failures on idempotent lookups, bounded within a strict overall budget.
- **Private / Link-Local IP Guard:** By default, block cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, etc.) and optionally block RFC1918/loopback ranges (`blockPrivateIps: true` by default in cloud mode; explicitly overridable for VPC/sidecar localhost deployments).

---

## 6. Optional Per-Request SDK Hook

Inside `@easy-auth/sdk` backend middleware:

```typescript
export interface SdkVerifierOptions {
  jwksUri: string;
  issuer: string;
  audience: string;
  /** Optional real-time DB check executed after JWT verification */
  validatePrincipal?: (principal: AuthPrincipal) => Promise<{
    enabled: boolean;
    reason?: string;
  }>;
  /** Optional cache TTL in ms (default 0 = no cache, check every request) */
  validationCacheTtlMs?: number;
}
```

If `validatePrincipal` throws or returns `{ enabled: false }`, the middleware MUST fail closed (`403 USER_DISABLED` or `503 VALIDATION_UNAVAILABLE`).
