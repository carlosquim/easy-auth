import { permissionMatches, scopeMatches } from "./policy.js";
import type { AuthScope, PermissionSnapshot, ScopedRoleGrant } from "./types.js";

export interface PermissionMatcherOptions {
  readonly allowWildcards?: boolean | undefined;
  readonly globalGrantsApplyToScopes?: boolean | undefined;
}

export interface PermissionMatcher {
  can(permission: string, scope?: AuthScope): boolean;
  hasRole(roleName: string, scope?: AuthScope): boolean;
}

function normalizeRoleGrant(grant: string | ScopedRoleGrant): ScopedRoleGrant {
  return typeof grant === "string" ? { role: grant } : grant;
}

/**
 * Pure, synchronous, browser-safe permission matcher consuming a serialized `PermissionSnapshot`.
 * Shares matching semantics with the backend authorizer for UI hints (never a security boundary).
 */
export function createPermissionMatcher(
  snapshot: PermissionSnapshot,
  options: PermissionMatcherOptions = {},
): PermissionMatcher {
  const allowWildcards = options.allowWildcards === true;
  const globalGrantsApplyToScopes = options.globalGrantsApplyToScopes ?? true;

  return {
    can(permission: string, scope?: AuthScope): boolean {
      for (const grant of snapshot.permissions) {
        if (
          permissionMatches(grant.permission, permission, allowWildcards) &&
          scopeMatches(grant.scope, scope, globalGrantsApplyToScopes)
        ) {
          return true;
        }
      }
      return false;
    },
    hasRole(roleName: string, scope?: AuthScope): boolean {
      for (const rawGrant of snapshot.roles) {
        const grant = normalizeRoleGrant(rawGrant);
        if (grant.role === roleName && scopeMatches(grant.scope, scope, globalGrantsApplyToScopes)) {
          return true;
        }
      }
      return false;
    },
  };
}
