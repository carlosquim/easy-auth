import { RbacResolutionError } from "./errors.js";
import {
  EXACT_PERMISSION_RE,
  compileRolePolicy,
  isValidPermissionSyntax,
  isValidScope,
  permissionMatches,
  scopeMatches,
} from "./policy.js";
import type {
  AuthPrincipal,
  AuthScope,
  AuthorizationDecision,
  Authorizer,
  AuthorizerOptions,
  CheckOptions,
  PermissionCheck,
  PermissionSnapshot,
  ResolvedGrants,
  ScopedPermissionGrant,
  ScopedRoleGrant,
} from "./types.js";

function normalizeRoleGrant(grant: string | ScopedRoleGrant): ScopedRoleGrant {
  return typeof grant === "string" ? { role: grant } : grant;
}

function isAuthenticatedPrincipal(principal: AuthPrincipal | null | undefined): principal is AuthPrincipal {
  return principal !== null && principal !== undefined && typeof principal.subject === "string" && principal.subject.length > 0;
}

function scopeKey(scope: AuthScope | undefined): string {
  if (scope === undefined) {
    return "global";
  }
  return `${scope.type.length}:${scope.type}\0${scope.id}`;
}

/**
 * Creates a strict default-deny RBAC authorizer with startup DAG cycle validation (SEC-020),
 * strict scope isolation & wildcard gating (SEC-021), optional ABAC-lite predicates,
 * and per-context `RoleResolver` memoization.
 */
export function createAuthorizer<TContext = unknown>(
  options: AuthorizerOptions<TContext>,
): Authorizer<TContext> {
  const allowWildcards = options.allowWildcards === true;
  const globalGrantsApplyToScopes = options.globalGrantsApplyToScopes ?? true;
  const compiled = compileRolePolicy(options.roles, allowWildcards);
  const predicates = options.predicates;

  // Per-request memoization keyed by object context and principal subject to avoid cross-principal leakage
  const contextCache = new WeakMap<object, Map<string, Promise<ResolvedGrants>>>();

  const resolveGrants = async (
    principal: AuthPrincipal,
    context: TContext | undefined,
  ): Promise<ResolvedGrants> => {
    if (context !== null && typeof context === "object") {
      let bySubject = contextCache.get(context);
      if (bySubject === undefined) {
        bySubject = new Map<string, Promise<ResolvedGrants>>();
        contextCache.set(context, bySubject);
      }
      const existing = bySubject.get(principal.subject);
      if (existing !== undefined) {
        return existing;
      }
      const pending = (async () => {
        try {
          return await options.resolver.resolve(principal, context);
        } catch (cause) {
          throw new RbacResolutionError("Failed to resolve authorization grants.", { cause });
        }
      })();
      bySubject.set(principal.subject, pending);
      try {
        return await pending;
      } catch (err) {
        bySubject.delete(principal.subject);
        throw err;
      }
    }

    try {
      return await options.resolver.resolve(principal, context);
    } catch (cause) {
      throw new RbacResolutionError("Failed to resolve authorization grants.", { cause });
    }
  };

  const emitDecision = (
    principal: AuthPrincipal | null | undefined,
    permission: string,
    scope: AuthScope | undefined,
    decision: AuthorizationDecision,
  ): AuthorizationDecision => {
    options.onDecision?.({ principal, permission, scope, decision });
    return decision;
  };

  const explain = async (
    principal: AuthPrincipal | null | undefined,
    permission: string,
    checkOptions?: CheckOptions<TContext>,
  ): Promise<AuthorizationDecision> => {
    const scope = checkOptions?.scope;

    if (!isAuthenticatedPrincipal(principal)) {
      return emitDecision(principal, permission, scope, {
        allowed: false,
        reason: "unauthenticated",
      });
    }

    if (!EXACT_PERMISSION_RE.test(permission)) {
      return emitDecision(principal, permission, scope, {
        allowed: false,
        reason: "missing_permission",
      });
    }

    if (scope !== undefined && !isValidScope(scope)) {
      return emitDecision(principal, permission, scope, {
        allowed: false,
        reason: "scope_mismatch",
      });
    }

    const grants = await resolveGrants(principal, checkOptions?.context);

    let matchedRole: string | undefined;
    let matchedPermission: string | undefined;
    let matchedByScopeMismatch = false;

    for (const rawGrant of grants.roles ?? []) {
      const grant = normalizeRoleGrant(rawGrant);
      const rolePerms = compiled.effectivePermissions.get(grant.role);
      if (rolePerms === undefined) {
        options.onWarning?.(`Unknown role "${grant.role}" returned by RoleResolver; ignoring.`);
        continue;
      }
      for (const grantedPerm of rolePerms) {
        if (permissionMatches(grantedPerm, permission, allowWildcards)) {
          if (scopeMatches(grant.scope, scope, globalGrantsApplyToScopes)) {
            matchedRole = grant.role;
            matchedPermission = grantedPerm;
            break;
          }
          matchedByScopeMismatch = true;
        }
      }
      if (matchedPermission !== undefined) {
        break;
      }
    }

    if (matchedPermission === undefined) {
      for (const direct of grants.directPermissions ?? []) {
        if (!isValidPermissionSyntax(direct.permission, allowWildcards)) {
          options.onWarning?.(
            `Invalid or disallowed direct permission "${direct.permission}" returned by RoleResolver; ignoring.`,
          );
          continue;
        }
        if (permissionMatches(direct.permission, permission, allowWildcards)) {
          if (scopeMatches(direct.scope, scope, globalGrantsApplyToScopes)) {
            matchedPermission = direct.permission;
            break;
          }
          matchedByScopeMismatch = true;
        }
      }
    }

    if (matchedPermission === undefined) {
      return emitDecision(principal, permission, scope, {
        allowed: false,
        reason: matchedByScopeMismatch ? "scope_mismatch" : "missing_permission",
      });
    }

    const predicate = predicates?.[permission];
    if (predicate !== undefined) {
      let predicateAllowed: boolean;
      try {
        predicateAllowed =
          (await predicate({
            principal,
            permission,
            scope,
            resource: checkOptions?.resource,
            context: checkOptions?.context,
          })) === true;
      } catch (cause) {
        throw new RbacResolutionError("Authorization predicate evaluation failed.", { cause });
      }
      if (!predicateAllowed) {
        return emitDecision(principal, permission, scope, {
          allowed: false,
          reason: "predicate_denied",
        });
      }
      return emitDecision(principal, permission, scope, {
        allowed: true,
        reason: "matched_predicate",
        matchedRole,
        matchedPermission,
      });
    }

    return emitDecision(principal, permission, scope, {
      allowed: true,
      reason: matchedRole !== undefined ? "matched_role" : "matched_direct_permission",
      matchedRole,
      matchedPermission,
    });
  };

  const can = async (
    principal: AuthPrincipal | null | undefined,
    permission: string,
    checkOptions?: CheckOptions<TContext>,
  ): Promise<boolean> => {
    const decision = await explain(principal, permission, checkOptions);
    return decision.allowed;
  };

  const canAll = async (
    principal: AuthPrincipal | null | undefined,
    checks: readonly PermissionCheck[],
    context?: TContext,
  ): Promise<boolean> => {
    if (!isAuthenticatedPrincipal(principal)) {
      return false;
    }
    for (const check of checks) {
      const allowed = await can(principal, check.permission, {
        scope: check.scope,
        resource: check.resource,
        context,
      });
      if (!allowed) {
        return false;
      }
    }
    return true;
  };

  const canAny = async (
    principal: AuthPrincipal | null | undefined,
    checks: readonly PermissionCheck[],
    context?: TContext,
  ): Promise<boolean> => {
    if (!isAuthenticatedPrincipal(principal) || checks.length === 0) {
      return false;
    }
    for (const check of checks) {
      const allowed = await can(principal, check.permission, {
        scope: check.scope,
        resource: check.resource,
        context,
      });
      if (allowed) {
        return true;
      }
    }
    return false;
  };

  const hasRole = async (
    principal: AuthPrincipal | null | undefined,
    roleName: string,
    roleOptions?: Pick<CheckOptions<TContext>, "scope" | "context">,
  ): Promise<boolean> => {
    if (!isAuthenticatedPrincipal(principal)) {
      return false;
    }
    if (roleOptions?.scope !== undefined && !isValidScope(roleOptions.scope)) {
      return false;
    }
    const grants = await resolveGrants(principal, roleOptions?.context);
    for (const rawGrant of grants.roles ?? []) {
      const grant = normalizeRoleGrant(rawGrant);
      const inherited = compiled.effectiveRoles.get(grant.role);
      if (inherited === undefined) {
        options.onWarning?.(`Unknown role "${grant.role}" returned by RoleResolver; ignoring.`);
        continue;
      }
      if (
        inherited.has(roleName) &&
        scopeMatches(grant.scope, roleOptions?.scope, globalGrantsApplyToScopes)
      ) {
        return true;
      }
    }
    return false;
  };

  const snapshot = async (
    principal: AuthPrincipal,
    context?: TContext,
  ): Promise<PermissionSnapshot> => {
    if (!isAuthenticatedPrincipal(principal)) {
      return { roles: [], permissions: [] };
    }
    const grants = await resolveGrants(principal, context);
    const expandedRoles: ScopedRoleGrant[] = [];
    const seenRoles = new Set<string>();
    const permissions: ScopedPermissionGrant[] = [];
    const seenPermissions = new Set<string>();

    const addPermission = (permission: string, scope: AuthScope | undefined): void => {
      const key = `${permission}\0${scopeKey(scope)}`;
      if (seenPermissions.has(key)) {
        return;
      }
      seenPermissions.add(key);
      permissions.push(scope !== undefined ? { permission, scope } : { permission });
    };

    for (const rawGrant of grants.roles ?? []) {
      const grant = normalizeRoleGrant(rawGrant);
      const inherited = compiled.effectiveRoles.get(grant.role);
      const rolePerms = compiled.effectivePermissions.get(grant.role);
      if (inherited === undefined || rolePerms === undefined) {
        options.onWarning?.(`Unknown role "${grant.role}" returned by RoleResolver; ignoring.`);
        continue;
      }
      for (const roleName of inherited) {
        const rKey = `${roleName}\0${scopeKey(grant.scope)}`;
        if (!seenRoles.has(rKey)) {
          seenRoles.add(rKey);
          expandedRoles.push(grant.scope !== undefined ? { role: roleName, scope: grant.scope } : { role: roleName });
        }
      }
      for (const perm of rolePerms) {
        addPermission(perm, grant.scope);
      }
    }

    for (const direct of grants.directPermissions ?? []) {
      if (!isValidPermissionSyntax(direct.permission, allowWildcards)) {
        options.onWarning?.(
          `Invalid or disallowed direct permission "${direct.permission}" returned by RoleResolver; ignoring.`,
        );
        continue;
      }
      if (direct.scope !== undefined && !isValidScope(direct.scope)) {
        continue;
      }
      addPermission(direct.permission, direct.scope);
    }

    return { roles: expandedRoles, permissions };
  };

  return {
    can,
    canAll,
    canAny,
    hasRole,
    explain,
    snapshot,
  };
}
