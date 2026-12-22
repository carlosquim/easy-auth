/**
 * Minimal, provider-agnostic identity consumed by `@easy-auth/rbac`.
 * Zero coupling to OIDC or `@easy-auth/core`.
 */
export interface AuthPrincipal {
  readonly subject: string;
  readonly provider?: string | undefined;
  readonly providerSub?: string | undefined;
  readonly appId?: string | undefined;
  readonly appUserId?: string | undefined;
  readonly appClaims?: Readonly<Record<string, string | number | boolean>> | undefined;
}

export interface AuthScope {
  readonly type: string;
  readonly id: string;
}

export interface RoleDefinition {
  readonly name: string;
  readonly permissions: readonly string[];
  /** Optional parent roles whose permissions are inherited */
  readonly extends?: readonly string[] | undefined;
  readonly description?: string | undefined;
}

export interface ScopedRoleGrant {
  readonly role: string;
  readonly scope?: AuthScope | undefined;
}

export interface ScopedPermissionGrant {
  readonly permission: string;
  readonly scope?: AuthScope | undefined;
}

export interface ResolvedGrants {
  readonly roles: readonly (string | ScopedRoleGrant)[];
  readonly directPermissions?: readonly ScopedPermissionGrant[] | undefined;
}

export interface RoleResolver<TContext = unknown> {
  resolve(principal: AuthPrincipal, ctx?: TContext): Promise<ResolvedGrants>;
}

export interface PermissionPredicateInput<TContext = unknown> {
  readonly principal: AuthPrincipal;
  readonly permission: string;
  readonly scope?: AuthScope | undefined;
  readonly resource?: unknown;
  readonly context?: TContext | undefined;
}

export type PermissionPredicate<TContext = unknown> = (
  input: PermissionPredicateInput<TContext>,
) => boolean | Promise<boolean>;

export interface PermissionCheck {
  readonly permission: string;
  readonly scope?: AuthScope | undefined;
  readonly resource?: unknown;
}

export type AuthorizationReason =
  | "matched_role"
  | "matched_direct_permission"
  | "matched_predicate"
  | "unauthenticated"
  | "missing_permission"
  | "scope_mismatch"
  | "predicate_denied";

export interface AuthorizationDecision {
  readonly allowed: boolean;
  readonly reason: AuthorizationReason;
  readonly matchedRole?: string | undefined;
  readonly matchedPermission?: string | undefined;
}

export interface PermissionSnapshot {
  readonly roles: readonly (string | ScopedRoleGrant)[];
  readonly permissions: readonly ScopedPermissionGrant[];
}

export interface CheckOptions<TContext = unknown> {
  readonly scope?: AuthScope | undefined;
  readonly resource?: unknown;
  readonly context?: TContext | undefined;
}

export interface AuthorizerDecisionEvent {
  readonly principal: AuthPrincipal | null | undefined;
  readonly permission: string;
  readonly scope?: AuthScope | undefined;
  readonly decision: AuthorizationDecision;
}

export interface AuthorizerOptions<TContext = unknown> {
  readonly roles: readonly RoleDefinition[];
  readonly resolver: RoleResolver<TContext>;
  /** Wildcard permissions (`*`, `<resource>:*`) are prohibited unless explicitly enabled (SEC-021). */
  readonly allowWildcards?: boolean | undefined;
  /** Whether unscoped global grants apply to scoped checks (default true). Never applies in reverse. */
  readonly globalGrantsApplyToScopes?: boolean | undefined;
  /** Optional ABAC-lite narrowing predicates keyed by exact permission string. */
  readonly predicates?: Readonly<Record<string, PermissionPredicate<TContext>>> | undefined;
  readonly onWarning?: ((message: string) => void) | undefined;
  readonly onDecision?: ((event: AuthorizerDecisionEvent) => void) | undefined;
}

export interface Authorizer<TContext = unknown> {
  can(
    principal: AuthPrincipal | null | undefined,
    permission: string,
    options?: CheckOptions<TContext>,
  ): Promise<boolean>;
  canAll(
    principal: AuthPrincipal | null | undefined,
    checks: readonly PermissionCheck[],
    context?: TContext,
  ): Promise<boolean>;
  canAny(
    principal: AuthPrincipal | null | undefined,
    checks: readonly PermissionCheck[],
    context?: TContext,
  ): Promise<boolean>;
  hasRole(
    principal: AuthPrincipal | null | undefined,
    roleName: string,
    options?: Pick<CheckOptions<TContext>, "scope" | "context">,
  ): Promise<boolean>;
  explain(
    principal: AuthPrincipal | null | undefined,
    permission: string,
    options?: CheckOptions<TContext>,
  ): Promise<AuthorizationDecision>;
  /** Serializes effective permissions for frontend UI hints (never a security boundary). */
  snapshot(principal: AuthPrincipal, context?: TContext): Promise<PermissionSnapshot>;
}
