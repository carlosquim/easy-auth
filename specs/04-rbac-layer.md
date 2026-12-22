# 04 — Decoupled RBAC & Scoped Authorization Layer (`@easy-auth/rbac`)

**Status:** Draft Specification  
**Owning Package:** `@easy-auth/rbac`  
**Related Invariants:** `SEC-019`, `SEC-020`, `SEC-021`, `SEC-022`

---

## 1. Architectural Independence

`@easy-auth/rbac` is a **completely decoupled authorization library** with **zero runtime or type dependency** on `@easy-auth/core` or `@easy-auth/service`.

- **Authentication (AuthN)** answers *"Who is the user?"* (`@easy-auth/service` + `@easy-auth/sdk`).
- **Authorization (AuthZ)** answers *"What can this user do on this resource in this app?"* (`@easy-auth/rbac`).

### Principal Handoff Contract

`@easy-auth/rbac` consumes only a minimal, provider-agnostic `AuthPrincipal`:

```typescript
export interface AuthPrincipal {
  readonly subject: string;
  readonly provider?: string;
  readonly providerSub?: string;
  readonly appId?: string;
  readonly appUserId?: string;
  readonly appClaims?: Readonly<Record<string, string | number | boolean>>;
}
```

`@easy-auth/sdk` produces a shape directly assignable to `AuthPrincipal`, while any application can also pass principals from tests or other auth mechanisms.

---

## 2. Core Data Model

### 2.1 Permissions

- Canonical string format: `<resource>:<action>` (e.g., `invoices:read`, `invoices:approve`, `users:invite`).
- Validation pattern: `^[a-z0-9_.-]+:[a-z0-9_.-]+$` (when `allowWildcards: false`, the default).
- **Wildcards (`SEC-021`):** `<resource>:*` or `*` MUST be rejected at policy registration time unless the authorizer explicitly sets `allowWildcards: true`.

### 2.2 Scopes (Multi-Tenant / Resource Isolation)

Authorization checks optionally target a scope:

```typescript
export interface AuthScope {
  readonly type: string; // e.g., "org", "workspace", "project"
  readonly id: string;   // e.g., "org_123"
}
```

- A **global grant** (`scope` omitted) applies globally (and to scoped checks only if configured `globalGrantsApplyToScopes: true`, default `true`; never the reverse).
- A **scoped grant** (`{ type: "org", id: "org_123" }`) applies **ONLY** when checking that exact `(type, id)` pair.

### 2.3 Roles & Inheritance DAG (`SEC-020`)

```typescript
export interface RoleDefinition {
  readonly name: string;
  readonly permissions: readonly string[];
  /** Optional parent roles whose permissions are inherited */
  readonly extends?: readonly string[];
  readonly description?: string;
}
```

- **`SEC-020` (Cycle & Reference Validation):** When `createAuthorizer({ roles, ... })` initializes:
  1. Every role listed in `extends` MUST exist in `roles` (throw `InvalidRbacPolicyError` on unknown parent role).
  2. Perform topological / DFS cycle detection across `extends`; throw `InvalidRbacPolicyError` immediately if any cycle exists (e.g., `A -> B -> A`).
  3. Pre-compute flattened effective permission sets per role at startup for deterministic `O(1)` lookup.

---

## 3. Pluggable `RoleResolver` Interface

Each application resolves a user's roles and direct permissions from its own database, ORM, or cache:

```typescript
export interface ScopedRoleGrant {
  readonly role: string;
  readonly scope?: AuthScope;
}

export interface ScopedPermissionGrant {
  readonly permission: string;
  readonly scope?: AuthScope;
}

export interface ResolvedGrants {
  readonly roles: readonly (string | ScopedRoleGrant)[];
  readonly directPermissions?: readonly ScopedPermissionGrant[];
}

export interface RoleResolver<TContext = unknown> {
  resolve(principal: AuthPrincipal, ctx?: TContext): Promise<ResolvedGrants>;
}
```

- Unknown role names returned by `RoleResolver` (e.g., stale DB strings) MUST yield zero permissions (never throw to accidentally skip checks or fall back to allow) and emit a structured warning.

---

## 4. Authorizer Engine & Default-Deny Semantics (`SEC-019`, `SEC-021`)

### 4.1 Evaluation Rules

- **`SEC-019` (Strict Default-Deny):**
  - If `principal` is `null` or `undefined` -> `allowed: false`.
  - If `RoleResolver` is missing, returns empty grants, or throws -> fail closed (`allowed: false` or propagate error to middleware which returns `403`/`503`; NEVER allow).
  - If no granted role or direct permission matches the requested permission (and scope, if provided) -> `allowed: false`.
- **Optional ABAC-lite Predicates:** Rules MAY attach an optional synchronous/async predicate `(principal, scope, resourceCtx) => boolean` (e.g., checking `resource.ownerId === principal.appUserId`). The predicate can only **narrow** or explicitly grant a declared rule—never bypass a denied permission if another rule isn't satisfied.

### 4.2 Authorizer API

```typescript
export interface PermissionCheck {
  readonly permission: string;
  readonly scope?: AuthScope;
  readonly resource?: unknown;
}

export interface AuthorizationDecision {
  readonly allowed: boolean;
  readonly reason:
    | "matched_role"
    | "matched_direct_permission"
    | "matched_predicate"
    | "unauthenticated"
    | "missing_permission"
    | "scope_mismatch"
    | "predicate_denied";
  readonly matchedRole?: string;
  readonly matchedPermission?: string;
}

export interface Authorizer {
  can(principal: AuthPrincipal | null | undefined, permission: string, options?: { scope?: AuthScope; resource?: unknown }): Promise<boolean>;
  canAll(principal: AuthPrincipal | null | undefined, checks: readonly PermissionCheck[]): Promise<boolean>;
  canAny(principal: AuthPrincipal | null | undefined, checks: readonly PermissionCheck[]): Promise<boolean>;
  explain(principal: AuthPrincipal | null | undefined, permission: string, options?: { scope?: AuthScope; resource?: unknown }): Promise<AuthorizationDecision>;
  /** Serializes effective permissions for frontend UI hints (never a security boundary) */
  snapshot(principal: AuthPrincipal): Promise<{
    roles: readonly (string | ScopedRoleGrant)[];
    permissions: readonly ScopedPermissionGrant[];
  }>;
}
```

---

## 5. Backend Guards & Frontend Helpers

### 5.1 Backend Route Guards (`@easy-auth/rbac/express`, `fastify`, `next`)

- **`requirePermission(authorizer, permission, resolveScope?)`**
- **`requireAnyPermission(authorizer, checks)`**
- **`requireRole(authorizer, roleName, resolveScope?)`**

**Response Contract:**
- Missing `principal` -> HTTP `401` (`{ error: "UNAUTHENTICATED" }`).
- `allowed === false` -> HTTP `403` (`{ error: "FORBIDDEN" }`).
- **Information Leakage Rule (`SEC-022`):** HTTP `403` responses MUST NOT leak internal role names, missing permission strings, or policy rules to clients (keep detailed `explain()` output in server audit logs only).

### 5.2 Frontend UI Helpers (`@easy-auth/rbac/react`)

- `RbacProvider`, `useCan(permission, scope?)`, `<Can permission="..." fallback={...}>` consuming the output of an app endpoint backed by `authorizer.snapshot(principal)`.
- **Explicit Security Note:** Frontend helpers exist strictly for UX/rendering convenience. Every mutating or sensitive API endpoint MUST enforce `@easy-auth/rbac` guards on the backend.

---

## 6. End-to-End Integration Sketch

```typescript
// 1. Verify Bearer JWT with @easy-auth/sdk (produces AuthPrincipal)
app.use("/api", easyAuthMiddleware({
  jwksUri: "https://auth.my-app.internal/.well-known/jwks.json",
  issuer: "https://auth.my-app.internal",
  audience: "invoice-app",
}));

// 2. Enforce app-specific RBAC with @easy-auth/rbac
app.post(
  "/api/orgs/:orgId/invoices/:id/approve",
  requirePermission(authorizer, "invoices:approve", (req) => ({
    type: "org",
    id: req.params.orgId,
  })),
  approveInvoiceHandler
);
```
