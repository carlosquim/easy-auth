/**
 * Thrown at authorizer initialization time when a role policy is malformed:
 * invalid permission syntax, disallowed wildcards, duplicate role names,
 * dangling `extends` references, or cyclic role inheritance (SEC-020, SEC-021).
 */
export class InvalidRbacPolicyError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "InvalidRbacPolicyError";
  }
}

/**
 * Thrown when `RoleResolver.resolve()` or an ABAC-lite predicate fails at runtime,
 * allowing backend middleware to fail closed with HTTP 503 without leaking internal
 * details (SEC-019, SEC-022).
 */
export class RbacResolutionError extends Error {
  public constructor(message = "Authorization service unavailable.", options?: { cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "RbacResolutionError";
  }
}
