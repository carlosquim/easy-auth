export { createAuthorizer } from "./authorizer.js";
export { InvalidRbacPolicyError, RbacResolutionError } from "./errors.js";
export {
  createPermissionMatcher,
  type PermissionMatcher,
  type PermissionMatcherOptions,
} from "./matcher.js";
export {
  EXACT_PERMISSION_RE,
  ROLE_NAME_RE,
  WILDCARD_PERMISSION_RE,
  compileRolePolicy,
  isValidPermissionSyntax,
  isValidScope,
  permissionMatches,
  scopeMatches,
  type CompiledRolePolicy,
} from "./policy.js";
export type {
  AuthPrincipal,
  AuthScope,
  AuthorizationDecision,
  AuthorizationReason,
  Authorizer,
  AuthorizerDecisionEvent,
  AuthorizerOptions,
  CheckOptions,
  PermissionCheck,
  PermissionPredicate,
  PermissionPredicateInput,
  PermissionSnapshot,
  ResolvedGrants,
  RoleDefinition,
  RoleResolver,
  ScopedPermissionGrant,
  ScopedRoleGrant,
} from "./types.js";
