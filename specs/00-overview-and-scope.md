# 00 — Overview, Scope, and Architecture Boundaries

**Status:** Draft Specification  
**Project:** `easy-auth` (`@easy-auth/*`)  

---

## 1. Problem Statement

Teams operating multiple web applications—often across multiple clients or environments—repeatedly re-implement the same security-critical authentication plumbing:

1. Google and Microsoft Entra ID OpenID Connect (OIDC) authorization flows.
2. Token minting, asymmetric key rotation, and refresh-token replay protection.
3. Checking whether an authenticated user is still active/enabled inside each application's own database.
4. Enforcing post-login Role-Based Access Control (RBAC) tailored to each application.

Duplicating auth code across repositories slows down security patching whenever an OIDC vulnerability or dependency CVE appears. At the same time, forcing every application and client into a single centralized Identity Provider (IdP) fails when **each app or client tenant must keep its own Google/Microsoft Client IDs, client secrets, redirect URIs, signing keys, and user database**.

`easy-auth` solves this by providing a **single, auditable, versioned codebase** that deploys cleanly **per application or per client by default**, while supporting **multi-app registry mode** when centralized hosting is desired.

---

## 2. Design Goals

- **Single-Point Security Maintenance:** Fix a bug or upgrade an OIDC/JWT dependency once in `easy-auth`, release a new Docker image / npm version, and roll it out uniformly across applications.
- **Credential & Tenant Isolation:** Every application (even in multi-app mode) maintains isolated Google/Microsoft OAuth credentials, tenant policies, redirect allowlists, branding, and backend validation secrets.
- **Strict Per-Provider Identity:** Identities are scoped strictly to `(provider, sub)`. Google and Microsoft accounts are never merged automatically by email.
- **Stateless API Verification + Immediate Session Control:** Applications verify short-lived JWT Bearer tokens offline via JWKS (`5–15` minute TTL), while refresh token rotation + optional fail-closed backend validation ensure disabled users lose access promptly.
- **Zero-Coupling RBAC:** Authorization (`@easy-auth/rbac`) consumes only a verified `AuthPrincipal` and has zero dependency on OIDC internals or `@easy-auth/core`.
- **AI Security Scanner Ready:** Small surface area, minimal pinned dependencies, explicit security invariants (`SEC-001`..`SEC-022`), and an offline-buildable `Dockerfile` running a comprehensive negative/abuse test suite.

---

## 3. Explicit Non-Goals

To keep the attack surface small and auditable, `easy-auth` explicitly **will NOT**:

1. **Store passwords or manage password resets:** Authentication delegates strictly to Google OIDC and Microsoft Entra ID v2.0.
2. **Act as a general SAML 2.0 / LDAP / Kerberos enterprise IAM:** Use Keycloak or Authentik if legacy enterprise federation is required.
3. **Auto-link identities across providers:** A Google login and a Microsoft login with the same email address remain distinct identities (`google:<sub>` vs. `microsoft:<sub>`).
4. **Own application user directories or admin UIs:** Each application retains full ownership of its users, enable/disable flags, and role assignments in its own database.
5. **Embed raw custom HTML/JS on the Hosted Login Page:** The built-in login screen supports validated safe theme tokens only.

---

## 4. Deployment Topologies

### Topology A (Default): Per-App / Per-Client Isolated Sidecar

Each application (or client deployment) runs its own isolated `@easy-auth/service` container alongside the app backend/SPA.

```text
+-----------------------------------------------------------------------+
|  App / Client Deployment (Isolated Boundary)                          |
|                                                                       |
|  +---------------+   1. Login / Token / Refresh    +---------------+  |
|  |  Webapp SPA   | <-----------------------------> |  easy-auth    |  |
|  |  (@easy-auth/ |                                 |  service      |  |
|  |   sdk)        |                                 |  (Container)  |  |
|  +-------+-------+                                 +-------+-------+  |
|          |                                                 |          |
|          | 2. Bearer JWT (Stateless)                       | 3. HMAC  |
|          v                                                 | Webhook  |
|  +---------------------------------+                       | (Opt.)   |
|  |  App Backend (Express/Fastify/  | <---------------------+          |
|  |  Next.js)                       |                                  |
|  |  - @easy-auth/sdk (JWKS verify) |                                  |
|  |  - @easy-auth/rbac (optional)   |                                  |
|  |  - App Database (user enabled?) |                                  |
|  +---------------------------------+                                  |
+-----------------------------------------------------------------------+
```

- **Isolation:** Compromising or misconfiguring one client's OAuth secrets, signing keys, or webhook secret cannot impact any other app or client.
- **Updates:** Rebuild/pull the new `easy-auth` container tag and bump `@easy-auth/sdk` (typically only needed on breaking protocol changes).

### Topology B (Optional): Multi-App Registry Mode

A single `@easy-auth/service` deployment serves multiple `appId` configurations loaded via `AppConfigProvider` (config file, env, or database).

```text
+-------------------------------------------------------------+
|  Shared @easy-auth/service (Multi-App Registry Mode)        |
|                                                             |
|  /apps/app-a/...  -> App A Google/MS creds + Key + Webhook  |
|  /apps/app-b/...  -> App B Google/MS creds + Key + Webhook  |
+-------------------+---------------------------+-------------+
                    |                           |
                    v                           v
              [ Webapp A ]                [ Webapp B ]
```

- Even in Topology B, every `appId` MUST keep isolated OAuth credentials, `redirectUri` allowlists, CORS `Origin` allowlists, refresh token families, and signing key audiences (`aud: appId`).

### Topology C (Optional): Embedded Engine

A Node.js/TypeScript backend imports `@easy-auth/core` directly, providing an in-process `UserValidator` and `StoreAdapter` without a separate container hop.

---

## 5. Monorepo Package Boundaries & Dependency DAG

```text
packages/
├── core/      # Pure TypeScript OIDC + JWT + Refresh Rotation engine
├── service/   # HTTP server, Hosted Login UI, Store adapters, Dockerfile
├── sdk/       # Browser SPA token manager + Backend middleware + Webhook verifier
└── rbac/      # Completely independent RBAC / scoped permissions engine
```

### Allowed Dependencies (Strict DAG)

| Package | Allowed Internal Dependencies | Prohibited Dependencies |
| :--- | :--- | :--- |
| `@easy-auth/core` | None | `service`, `sdk`, `rbac`, HTTP frameworks (`express`, `fastify`) |
| `@easy-auth/service` | `@easy-auth/core` | `sdk`, `rbac` |
| `@easy-auth/sdk` | None at runtime (may share pure TypeScript type/contract definitions via build-time or tiny `@easy-auth/types` if extracted later) | `@easy-auth/core` (must not pull OIDC client secrets or server adapters into SPAs), `@easy-auth/service` |
| `@easy-auth/rbac` | None | `@easy-auth/core`, `@easy-auth/service`, `@easy-auth/sdk` |

> **Rule:** `@easy-auth/sdk` browser entrypoints MUST be tree-shakeable and MUST NOT import Node-only crypto or server storage dependencies. `@easy-auth/rbac` MUST remain usable even if an application swaps out its authentication provider in the future.

---

## 6. Versioning & Single-Update Rollout Model

- **Monorepo Versioning:** `@easy-auth/core`, `@easy-auth/service`, and `@easy-auth/sdk` follow coordinated SemVer releases. `@easy-auth/rbac` versions independently or alongside minor/patch releases without forcing breaking auth changes.
- **Wire Contract Stability:** The HTTP endpoints, JWT claims, JWKS format, and validation webhook payload are versioned contracts. Security patches inside `@easy-auth/core` or `@easy-auth/service` (e.g., OIDC library CVEs, token validation fixes) deploy purely by updating the `@easy-auth/service` Docker image tag—without modifying or redeploying downstream webapps.
- **Minimal Dependency Policy:** Prefer Node.js built-in `node:crypto` and `fetch`, plus tightly vetted, minimal security primitives (`oauth4webapi`, `jose`, `zod`). All dependencies are pinned via `pnpm-lock.yaml`.
