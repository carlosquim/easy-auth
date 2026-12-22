# `easy-auth`

> A minimal, spec-driven, self-contained **OIDC (Google + Microsoft Entra ID) authentication engine, thin TypeScript SDK, and decoupled RBAC layer** built to be patched once and rolled out safely across many isolated web applications.

---

## Why `easy-auth`?

Modern web applications frequently duplicate OIDC flows, token rotation, backend user-status checks, and RBAC boilerplate across repositories. Yet centralizing all applications behind a single monolithic Identity Provider (IdP) is often impossible when each app or client requires **isolated Google/Microsoft OAuth Client IDs, secrets, redirect URIs, signing keys, and user databases**.

`easy-auth` resolves this tension:

- **Single codebase to update:** Patch OIDC, JWT, or security vulnerabilities in one public repository, cut a versioned container image / npm release, and roll it out across every app.
- **Isolated by default, centralizable by config:** Deploy `@easy-auth/service` as a dedicated per-app / per-client sidecar container, or run it in multi-app registry mode where each `appId` still retains completely isolated OAuth credentials and validation hooks.
- **Strict per-provider identity:** Users are identified canonically by `(provider, sub)` (`google:...` or `microsoft:...`). Google and Microsoft logins are never auto-linked by email, eliminating cross-provider account takeover classes (`nOAuth`) by design.
- **Optional fail-closed backend validation:** Verify that an authenticated user is still enabled in each app's own database at login and during refresh token rotation—without centralizing user tables.
- **Decoupled RBAC layer:** `@easy-auth/rbac` consumes only a minimal `AuthPrincipal` and has zero coupling to OIDC, letting every application define its own roles, scopes, and permissions.
- **Scanner-ready security architecture:** Designed from day one for Spec-Driven Development, strict TypeScript invariants, minimal pinned dependencies, offline-buildable Docker verification, and automated AI security auditing (Anthropic `oss-scanner`, OpenAI Daybreak, CodeQL, Semgrep, OSV-Scanner).

---

## Spec-Driven Development (SDD) Workflow

`easy-auth` treats the documents in [`specs/`](./specs) as the authoritative source of truth. Every implementation module, API contract, and security test traces directly to numbered requirements and security invariants (`SEC-001` through `SEC-022`).

### Specification Index

| Document | Scope |
| :--- | :--- |
| [00-overview-and-scope.md](./specs/00-overview-and-scope.md) | Problem statement, explicit non-goals, deployment topologies, monorepo boundaries, and rollout model |
| [01-oidc-and-identity.md](./specs/01-oidc-and-identity.md) | Google & Microsoft Entra ID OIDC flows, PKCE/state/nonce, `(provider, sub)` identity contract, Hosted Login UI & headless redirects |
| [02-tokens-and-sessions.md](./specs/02-tokens-and-sessions.md) | Two-stage SPA code exchange, stateless Access JWT (`EdDSA`/`RS256`), JWKS key rotation, refresh token rotation + reuse detection, `StoreAdapter` |
| [03-backend-validation.md](./specs/03-backend-validation.md) | Optional fail-closed "user enabled" verification, HMAC-SHA256 webhook protocol, SSRF hardening, and per-request SDK hook |
| [04-rbac-layer.md](./specs/04-rbac-layer.md) | Decoupled `@easy-auth/rbac` engine, permissions/scopes/role DAGs, `RoleResolver`, backend route guards, and UI helpers |
| [05-security-and-scanner-readiness.md](./specs/05-security-and-scanner-readiness.md) | STRIDE threat model, `SEC-001`..`SEC-022` security invariants, negative test matrix, and offline Docker / AI-scanner readiness |

---

## Monorepo Packages

| Package | Path | Purpose |
| :--- | :--- | :--- |
| `@easy-auth/core` | `packages/core` | Pure TypeScript OIDC engine (Google + Microsoft Entra ID), JWT minting/verification, refresh rotation + reuse detection, and pluggable interfaces (`StoreAdapter`, `UserValidator`, `AppConfigProvider`) |
| `@easy-auth/service` | `packages/service` | Standalone HTTP service + deterministic offline-buildable `Dockerfile`, supporting per-app sidecar mode (default) and multi-app registry mode |
| `@easy-auth/sdk` | `packages/sdk` | Thin TypeScript SDK: SPA in-memory Bearer token manager + silent refresh helper, Express/Fastify/Next.js JWKS middleware, webhook verifier, and optional per-request validation hook |
| `@easy-auth/rbac` | `packages/rbac` | Completely independent, default-deny RBAC & scoped permission engine consuming only `AuthPrincipal` |

---

## Quick Start & Verification

```bash
pnpm install --frozen-lockfile
pnpm typecheck
pnpm build
pnpm test:security
```

All security test suites run completely offline with zero external network dependencies.

## Hardened Container & Security Scanners

- [Dockerfile](./Dockerfile) — Multi-stage build with offline `tester` verification (`--network=none --target tester`) and minimal non-root `gcr.io/distroless/nodejs22-debian12:nonroot` runtime (`UID 65532`).
- [docker-compose.hardened.yml](./docker-compose.hardened.yml) — Reference read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, and bounded `tmpfs` deployment.
- [.oss-scanner/project.yaml](./.oss-scanner/project.yaml) & [.github/workflows/security.yml](./.github/workflows/security.yml) — Automated offline test, `pnpm audit`, CodeQL, Semgrep, and OSV-Scanner configuration.
- [SECURITY.md](./SECURITY.md) — Vulnerability disclosure policy and out-of-scope development flags.
