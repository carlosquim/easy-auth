import { InvalidRbacPolicyError } from "./errors.js";
import type { AuthScope, RoleDefinition } from "./types.js";

export const EXACT_PERMISSION_RE = /^[a-z0-9_.-]+:[a-z0-9_.-]+$/;
export const WILDCARD_PERMISSION_RE = /^(\*|[a-z0-9_.-]+:\*)$/;
export const ROLE_NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/;

export interface CompiledRolePolicy {
  readonly effectivePermissions: ReadonlyMap<string, readonly string[]>;
  readonly effectiveRoles: ReadonlyMap<string, ReadonlySet<string>>;
  readonly allowWildcards: boolean;
}

export function isValidScope(scope: AuthScope): boolean {
  return (
    typeof scope.type === "string" &&
    scope.type.length > 0 &&
    typeof scope.id === "string" &&
    scope.id.length > 0
  );
}

/** Validates permission string format, rejecting wildcards unless `allowWildcards` is true (SEC-021). */
export function isValidPermissionSyntax(permission: string, allowWildcards: boolean): boolean {
  if (EXACT_PERMISSION_RE.test(permission)) {
    return true;
  }
  return allowWildcards && WILDCARD_PERMISSION_RE.test(permission);
}

/**
 * Matches a granted permission against a requested exact permission string (SEC-021).
 * Wildcard matching is strictly gated behind `allowWildcards`.
 */
export function permissionMatches(
  granted: string,
  requested: string,
  allowWildcards: boolean,
): boolean {
  // Never allow requesting a wildcard string to bypass explicit permission checks
  if (!EXACT_PERMISSION_RE.test(requested)) {
    return false;
  }
  if (!isValidPermissionSyntax(granted, allowWildcards)) {
    return false;
  }
  if (granted === requested) {
    return true;
  }
  if (!allowWildcards) {
    return false;
  }
  if (granted === "*") {
    return true;
  }
  if (granted.endsWith(":*")) {
    const prefix = granted.slice(0, -1); // retains trailing ':'
    return requested.startsWith(prefix);
  }
  return false;
}

/**
 * Evaluates strict scope containment (SEC-021).
 * Scoped grants never satisfy global checks or different `(type, id)` pairs.
 */
export function scopeMatches(
  grantScope: AuthScope | undefined,
  requestedScope: AuthScope | undefined,
  globalGrantsApplyToScopes: boolean,
): boolean {
  if (requestedScope !== undefined) {
    if (!isValidScope(requestedScope)) {
      return false;
    }
    if (grantScope === undefined) {
      return globalGrantsApplyToScopes;
    }
    if (!isValidScope(grantScope)) {
      return false;
    }
    return grantScope.type === requestedScope.type && grantScope.id === requestedScope.id;
  }
  return grantScope === undefined;
}

/**
 * Validates role definitions, enforces wildcard gating (SEC-021), checks for dangling parents
 * and inheritance cycles via 3-color DFS (SEC-020), and pre-flattens effective role permissions.
 */
export function compileRolePolicy(
  roles: readonly RoleDefinition[],
  allowWildcards = false,
): CompiledRolePolicy {
  const roleMap = new Map<string, RoleDefinition>();

  for (const role of roles) {
    if (!ROLE_NAME_RE.test(role.name)) {
      throw new InvalidRbacPolicyError(`Invalid role name "${role.name}".`);
    }
    if (roleMap.has(role.name)) {
      throw new InvalidRbacPolicyError(`Duplicate role definition "${role.name}".`);
    }
    for (const perm of role.permissions) {
      if (!isValidPermissionSyntax(perm, allowWildcards)) {
        throw new InvalidRbacPolicyError(
          `Invalid permission "${perm}" in role "${role.name}"${allowWildcards ? "" : " (wildcards are disabled)"}.`,
        );
      }
    }
    roleMap.set(role.name, role);
  }

  for (const role of roles) {
    for (const parent of role.extends ?? []) {
      if (!roleMap.has(parent)) {
        throw new InvalidRbacPolicyError(
          `Role "${role.name}" extends unknown parent role "${parent}".`,
        );
      }
    }
  }

  // 0 = unvisited, 1 = visiting (on active stack), 2 = visited
  const state = new Map<string, 0 | 1 | 2>();
  const effectivePermissions = new Map<string, readonly string[]>();
  const effectiveRoles = new Map<string, ReadonlySet<string>>();

  const visit = (roleName: string, stack: string[]): void => {
    const current = state.get(roleName) ?? 0;
    if (current === 2) {
      return;
    }
    if (current === 1) {
      const cycleStart = stack.indexOf(roleName);
      const cycle = [...stack.slice(cycleStart >= 0 ? cycleStart : 0), roleName].join(" -> ");
      throw new InvalidRbacPolicyError(`Cyclic role inheritance detected: ${cycle}`);
    }

    state.set(roleName, 1);
    stack.push(roleName);

    const def = roleMap.get(roleName)!;
    const permSet = new Set<string>(def.permissions);
    const inheritedRoles = new Set<string>([roleName]);

    for (const parentName of def.extends ?? []) {
      visit(parentName, stack);
      for (const perm of effectivePermissions.get(parentName)!) {
        permSet.add(perm);
      }
      for (const ancestor of effectiveRoles.get(parentName)!) {
        inheritedRoles.add(ancestor);
      }
    }

    stack.pop();
    state.set(roleName, 2);
    effectivePermissions.set(roleName, [...permSet]);
    effectiveRoles.set(roleName, inheritedRoles);
  };

  for (const role of roles) {
    visit(role.name, []);
  }

  return {
    effectivePermissions,
    effectiveRoles,
    allowWildcards,
  };
}
