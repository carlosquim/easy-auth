# 05 — Threat Model, Security Invariants, and AI Scanner Readiness

**Status:** Draft Specification  
**Owning Packages:** All (`@easy-auth/core`, `@easy-auth/service`, `@easy-auth/sdk`, `@easy-auth/rbac`)  

---

## 1. STRIDE Threat Model

| Threat Category | Attack Vector | Impact | Primary Controls & Invariants |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Login CSRF (forged OIDC callback), JWT `alg: none` / `HS256` key confusion, Microsoft `nOAuth` email collision, forged validation webhook | Account takeover / unauthorized access | `SEC-001`, `SEC-002`, `SEC-004`, `SEC-005`, `SEC-006`, `SEC-009`, `SEC-017` |
| **Tampering** | Claim injection via backend webhook `claims` overwriting `sub`/`aud`, Hosted Login XSS via branding config, RBAC role cycle / wildcard escalation | Privilege escalation / XSS | `SEC-007`, `SEC-010`, `SEC-020`, `SEC-021` |
| **Repudiation** | Unaudited token theft/replay or undocumented disabled-user bypass | Delayed breach detection | `SEC-013`, `SEC-016`, `SEC-022` (structured audit events) |
| **Information Disclosure** | Token leakage via URL query/fragment, open redirect stealing `easy_code`, plaintext refresh tokens in Redis/DB, secrets in error logs | Credential theft | `SEC-003`, `SEC-008`, `SEC-012`, `SEC-022` |
| **Denial of Service** | Unbounded webhook latency, cyclic RBAC inheritance crashing evaluator, unbounded refresh token lifetimes | Service exhaustion / permanent sessions | `SEC-015`, `SEC-016`, `SEC-020` |
| **Elevation of Privilege** | Cross-app JWT replay (`aud` mismatch), RBAC scope leakage across tenants, CSRF on `/auth/refresh` | Cross-tenant / unauthorized actions | `SEC-009`, `SEC-014`, `SEC-019`, `SEC-021` |

---

## 2. Numbered Security Invariants (`SEC-001`..`SEC-022`)

Every invariant below is a **hard requirement**. Any PR violating an invariant or removing its corresponding test MUST be rejected.

| ID | Owning Package(s) | Normative Requirement |
| :--- | :--- | :--- |
| **`SEC-001`** | `core`, `service` | PKCE `S256` MUST be used on all upstream OIDC requests and required on SPA `/auth/login` -> `/auth/token` exchanges; `plain` or missing challenges MUST be rejected. |
| **`SEC-002`** | `core`, `service` | Upstream OIDC `state` and `nonce` MUST be 256-bit cryptographically random values bound to a single-use `HttpOnly; Secure; SameSite=Lax` transaction cookie (`__Host-easy_auth_tx` on HTTPS root). |
| **`SEC-003`** | `core`, `service` | `redirect_uri` MUST match an exact entry in the app's configured allowlist; wildcards, regexes, and prefix matching are prohibited. |
| **`SEC-004`** | `core` | Canonical identity MUST be `${provider}:${providerSub}`. Google and Microsoft accounts MUST NEVER be auto-linked by email. |
| **`SEC-005`** | `core` | Google ID Tokens MUST pass JWKS signature verification, `iss`, `aud`, `nonce`, `exp`, and `email_verified === true` (plus `hd` check when `allowedHostedDomains` is set). |
| **`SEC-006`** | `core` | Microsoft Entra ID MUST declare an explicit tenant policy (`single-tenant`, `multi-tenant-allowlist`, or opt-in `multi-tenant-any`), verify `iss === https://login.microsoftonline.com/{tid}/v2.0`, enforce `tid` allowlists, and enforce `xms_edov`/`email_verified` rules without treating email as a primary key (`nOAuth` defense). |
| **`SEC-007`** | `service` | Hosted Login Page branding MUST accept only validated safe tokens (escaped plain text, `https:` logo URLs, 6-digit hex colors) and MUST emit strict `Content-Security-Policy` and `X-Frame-Options: DENY`. |
| **`SEC-008`** | `core`, `service` | SPA callback redirects MUST carry only a single-use opaque `easy_code` (`<= 60s` TTL) and `state`—NEVER access tokens or refresh tokens in URL query strings or fragments. |
| **`SEC-009`** | `core`, `sdk` | Access JWTs MUST use `EdDSA` (default) or `RS256` only (`60s <= ttl <= 900s`). Verification MUST reject `alg: "none"` and `HS*` algorithms and MUST enforce `iss`, `aud`, `exp`, and `nbf`. |
| **`SEC-010`** | `core` | Claims returned by backend validation MUST be placed exclusively under `app_claims`, bounded to `<= 16` primitive keys (`<= 2048` bytes), and MUST NEVER overwrite reserved JWT claims. |
| **`SEC-011`** | `core`, `service` | JWKS key rotation MUST retain retired signing keys in `/.well-known/jwks.json` as verify-only for at least `maxAccessTokenTTL + clockSkew` before removal. |
| **`SEC-012`** | `core` | Opaque 256-bit refresh tokens MUST be persisted in `StoreAdapter` ONLY as SHA-256 hashes (never plaintext). |
| **`SEC-013`** | `core` | Refresh token rotation MUST execute via atomic Compare-And-Swap (CAS); presenting any previously rotated token hash MUST revoke the entire `familyId` immediately and emit an audit event. |
| **`SEC-014`** | `service`, `sdk` | Cookie-based `/auth/refresh` and `/auth/logout` MUST enforce strict `Origin` allowlists (never `*` with `Access-Control-Allow-Credentials: true`) and require `X-EasyAuth-CSRF: 1`. |
| **`SEC-015`** | `core` | Refresh families MUST enforce both sliding `expiresAt` and immutable `absoluteExpiresAt` ceilings. |
| **`SEC-016`** | `core`, `service`, `sdk` | When backend validation is enabled, timeouts, network/TLS errors, non-2xx responses, invalid schemas, or `enabled !== true` MUST fail closed and deny login/refresh. |
| **`SEC-017`** | `core`, `sdk` | Validation webhooks MUST be signed with `HMAC-SHA256(secret, "${timestamp}.${rawBody}")`, verified via constant-time comparison with timestamp skew `<= 300s` and dual-secret rotation support. |
| **`SEC-018`** | `core`, `service` | Webhook URLs MUST come strictly from trusted static app config, require HTTPS in production, disable HTTP redirects (`redirect: "error"`), and support private/link-local IP SSRF blocking. |
| **`SEC-019`** | `rbac` | `@easy-auth/rbac` MUST enforce strict default-deny semantics for null principals, missing grants, unknown roles, and unmatched permissions. |
| **`SEC-020`** | `rbac` | Cyclic or dangling `extends` role definitions MUST be rejected with `InvalidRbacPolicyError` at authorizer initialization time. |
| **`SEC-021`** | `rbac` | Scoped permissions MUST NOT leak across different `(type, id)` scopes, and wildcard permissions (`*`, `res:*`) MUST be rejected unless `allowWildcards: true` is explicitly set. |
| **`SEC-022`** | `core`, `service`, `sdk`, `rbac` | Secrets, `code_verifier`, raw refresh tokens, and internal policy structures MUST NEVER be written to logs or leaked in HTTP error bodies. |

---

## 3. Mandatory Negative & Abuse Test Matrix

All automated security suites (`pnpm test:security`) MUST include positive and negative tests covering every invariant:

| Invariant | Attack / Failure Case | Expected Outcome |
| :--- | :--- | :--- |
| `SEC-001` | Send `code_challenge_method=plain` or omit `code_challenge`; exchange `easy_code` with wrong `code_verifier` | `400 INVALID_PKCE` / `401 INVALID_GRANT`; code remains unusable |
| `SEC-002` | Replay OIDC callback URL without `txCookie`, or with mismatched `state` / `nonce` | `400 INVALID_TRANSACTION`; transaction not minted into `easy_code` |
| `SEC-003` | Pass `redirect_uri=https://evil.example/cb` or prefix-match `https://app.example.evil.com` | `400 INVALID_REDIRECT_URI` (no HTTP redirect) |
| `SEC-004` | Authenticate `ada@acme.com` via Google (`sub=1`), then `ada@acme.com` via Microsoft (`sub=2`) | Two distinct subjects: `google:1` and `microsoft:2` |
| `SEC-005` | Google token with `email_verified: false` or wrong `hd` when `allowedHostedDomains` is set | Callback fails closed (`access_denied`); no session created |
| `SEC-006` | MS token with `tid` outside allowlist, mismatched `iss`, or `xms_edov: false` | Callback fails closed; rejected before `easy_code` minting |
| `SEC-007` | Configure `title: "<script>alert(1)</script>"` or `logoUrl: "javascript:alert(1)"` | Config validation rejects `logoUrl`; HTML escapes `title`; CSP blocks inline scripts |
| `SEC-008` | Reuse same `easy_code` twice on `/auth/token` or after `61s` | Second/late request returns `400 INVALID_GRANT`; no token issued |
| `SEC-009` | Verify JWT signed with `alg: "none"`, `HS256` using public key, or `aud: "other-app"` | `@easy-auth/sdk` rejects with `401 INVALID_TOKEN` |
| `SEC-010` | Webhook returns `claims: { sub: "admin", aud: "other" }` or `17` keys / `>2KB` | Reserved claims remain untouched inside `app_claims` or schema rejects (`503`) |
| `SEC-011` | Rotate active signing key while old Access JWT (`kid_old`) is still unexpired | Old JWT still verifies cleanly via JWKS until overlap window ends |
| `SEC-012` | Inspect `StoreAdapter` after login/refresh | Raw refresh token string is absent; only SHA-256 hex digest is stored |
| `SEC-013` | Replay an already-rotated refresh token (`gen 1`) after `gen 2` was issued; concurrent refresh race | Entire `familyId` immediately revoked (`reuse_detected`); `gen 2` subsequently fails with `401 SESSION_REVOKED` |
| `SEC-014` | `POST /auth/refresh` with evil `Origin` or missing `X-EasyAuth-CSRF` header | `403 CSRF_REJECTED`; refresh token not rotated |
| `SEC-015` | Attempt refresh 1 second past `absoluteExpiresAt` | Family marked `expired`; `401 SESSION_EXPIRED` |
| `SEC-016` | Webhook times out, returns `HTTP 500`, returns `{ enabled: "yes" }`, or `{ enabled: false }` | Login/refresh denied (`503` or `403`); refresh family revoked on `enabled: false` |
| `SEC-017` | Webhook payload tampered by 1 byte or timestamp older than `301s` | `verifyValidationWebhook` returns invalid (`false` / throws) |
| `SEC-018` | Webhook returns `302 -> http://169.254.169.254/latest/meta-data` | Fetch aborts immediately (`redirect: "error"`); fail-closed `503` |
| `SEC-019` | `authorizer.can(null, "users:read")` or unknown role returned by resolver | Returns `false` (`401`/`403` in middleware) |
| `SEC-020` | Define `roleA extends roleB`, `roleB extends roleA` | `createAuthorizer` throws `InvalidRbacPolicyError` at init |
| `SEC-021` | User holds `invoices:approve` in `org_1`, checked against `org_2`; wildcard registered with default config | `org_2` check returns `false`; wildcard throws at init |
| `SEC-022` | Trigger OIDC/webhook/RBAC failures and inspect logs + HTTP bodies | Zero secrets, tokens, or policy internals exposed |

---

## 4. AI Security Scanner & Public Repository Readiness

To maximize auditability for human reviewers and automated bug-hunting programs (**Anthropic `oss-scanner`**, **OpenAI Daybreak**, **CodeQL**, **Semgrep**, **OSV-Scanner**), the repository adheres to the following engineering standards:

### 4.1 Dependency & Build Minimalism

- **Package Manager:** `pnpm` workspaces with `--frozen-lockfile` enforced in CI and Docker builds.
- **Runtime Dependencies:** Keep external dependencies strictly minimal and well-audited:
  - Crypto & JWT: Node built-in `node:crypto` + `jose`
  - OIDC client: `oauth4webapi`
  - Schema validation: `zod`
  - HTTP server (`service`): minimal framework (`fastify` or Node `http` / `hono`) with zero bloated plugin trees.
- **TypeScript Strictness:** `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `noImplicitOverride: true`.

### 4.2 Deterministic Offline-Buildable `Dockerfile`

Programs such as Anthropic `oss-scanner` compile and test repositories inside **isolated VMs with zero internet access**. Therefore, `easy-auth` MUST maintain a multi-stage `Dockerfile` (plus a dedicated `Dockerfile.scanner` or `test` target) supporting **offline build & test execution**:

1. **Stage 1 (`deps` / `offline-cache`):** `pnpm fetch --frozen-lockfile` pre-populates the local pnpm content-addressable store inside the image layer.
2. **Stage 2 (`builder` & `tester` — runnable with `--network=none`):**
   - `pnpm install --offline --frozen-lockfile`
   - `pnpm -r build`
   - `pnpm test` and `pnpm test:security` (all unit and negative security tests MUST use local mocks/loopback servers and `MemoryStoreAdapter` / local SQLite, requiring **zero external internet access**).
3. **Stage 3 (`runtime`):** Minimal distroless / non-root `node:22-slim` runtime image containing only production artifacts (`@easy-auth/service`), non-root UID, and read-only root filesystem compatibility.

### 4.3 Reference `.oss-scanner/project.yaml` Template

When `easy-auth` reaches adoption/maturity eligibility for `anthropics/oss-scanner`, enrollment expects a structure under `.oss-scanner/` (or `projects/easy-auth/` in the scanner repo):

```yaml
# Reference template for automated offline security scanning
name: easy-auth
language: typescript
repo: https://github.com/<owner>/easy-auth
license: MIT
build_and_test:
  offline: true
  commands:
    - pnpm install --offline --frozen-lockfile
    - pnpm -r typecheck
    - pnpm -r build
    - pnpm test:security
fuzz_or_security_targets:
  - packages/core/test/security
  - packages/service/test/security
  - packages/sdk/test/security
  - packages/rbac/test/security
```

### 4.4 Continuous Security CI & `SECURITY.md`

- **CI Pipeline (`.github/workflows/security.yml`):**
  - `pnpm audit --audit-level=high` + **OSV-Scanner** on `pnpm-lock.yaml`
  - **CodeQL** (JavaScript/TypeScript security-extended queries)
  - **Semgrep** (OWASP Top 10, JWT, SSRF, XSS rules)
  - Full `pnpm test:security` matrix + offline Docker test stage (`docker build --target tester` verified under `--network=none`).
- **`SECURITY.md`:** Documents supported versions, coordinated vulnerability reporting channel, explicit out-of-scope items (e.g., intentionally enabled `multi-tenant-any` or `ALLOW_INSECURE_LOCAL_WEBHOOK`), and the exact security invariants (`SEC-001`..`SEC-022`).
