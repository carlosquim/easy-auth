import { RbacResolutionError } from "../errors.js";
import type { AuthPrincipal, AuthScope, Authorizer, PermissionCheck } from "../types.js";

export interface FastifyRequestLike {
  readonly authPrincipal?: AuthPrincipal | null | undefined;
  readonly user?: AuthPrincipal | null | undefined;
  readonly params?: unknown;
}

export interface FastifyReplyLike {
  code(statusCode: number): FastifyReplyLike;
  send(payload: { readonly error: "UNAUTHENTICATED" | "FORBIDDEN" | "AUTHORIZATION_UNAVAILABLE" }): unknown;
}

export type FastifyPreHandler<TReq extends FastifyRequestLike = FastifyRequestLike> = (
  request: TReq,
  reply: FastifyReplyLike,
) => Promise<void>;

export interface FastifyGuardOptions<TReq extends FastifyRequestLike = FastifyRequestLike> {
  readonly getPrincipal?: ((request: TReq) => AuthPrincipal | null | undefined) | undefined;
  readonly resolveScope?: ((request: TReq) => AuthScope | undefined) | undefined;
  readonly resolveResource?: ((request: TReq) => unknown) | undefined;
}

function defaultGetPrincipal(request: FastifyRequestLike): AuthPrincipal | null | undefined {
  return request.authPrincipal ?? request.user;
}

function isAuthenticated(principal: AuthPrincipal | null | undefined): principal is AuthPrincipal {
  return principal !== null && principal !== undefined && typeof principal.subject === "string" && principal.subject.length > 0;
}

function handleGuardError(err: unknown, reply: FastifyReplyLike): void {
  if (err instanceof RbacResolutionError) {
    reply.code(503).send({ error: "AUTHORIZATION_UNAVAILABLE" });
    return;
  }
  throw err;
}

/**
 * Fastify `preHandler` hook enforcing a single permission (SEC-019, SEC-022).
 * Never leaks role names or missing permission strings in HTTP 403 responses.
 */
export function requirePermission<TReq extends FastifyRequestLike = FastifyRequestLike>(
  authorizer: Authorizer<TReq>,
  permission: string,
  scopeOrOptions?: ((request: TReq) => AuthScope | undefined) | FastifyGuardOptions<TReq>,
): FastifyPreHandler<TReq> {
  const opts: FastifyGuardOptions<TReq> =
    typeof scopeOrOptions === "function" ? { resolveScope: scopeOrOptions } : (scopeOrOptions ?? {});
  const getPrincipal = opts.getPrincipal ?? defaultGetPrincipal;

  return async (request, reply) => {
    const principal = getPrincipal(request);
    if (!isAuthenticated(principal)) {
      reply.code(401).send({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const allowed = await authorizer.can(principal, permission, {
        scope: opts.resolveScope?.(request),
        resource: opts.resolveResource?.(request),
        context: request,
      });
      if (!allowed) {
        reply.code(403).send({ error: "FORBIDDEN" });
      }
    } catch (err) {
      handleGuardError(err, reply);
    }
  };
}

/** Fastify `preHandler` allowing access if ANY of the checks succeed (SEC-019, SEC-022). */
export function requireAnyPermission<TReq extends FastifyRequestLike = FastifyRequestLike>(
  authorizer: Authorizer<TReq>,
  checks: readonly PermissionCheck[] | ((request: TReq) => readonly PermissionCheck[]),
  options?: Pick<FastifyGuardOptions<TReq>, "getPrincipal">,
): FastifyPreHandler<TReq> {
  const getPrincipal = options?.getPrincipal ?? defaultGetPrincipal;

  return async (request, reply) => {
    const principal = getPrincipal(request);
    if (!isAuthenticated(principal)) {
      reply.code(401).send({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const resolvedChecks = typeof checks === "function" ? checks(request) : checks;
      const allowed = await authorizer.canAny(principal, resolvedChecks, request);
      if (!allowed) {
        reply.code(403).send({ error: "FORBIDDEN" });
      }
    } catch (err) {
      handleGuardError(err, reply);
    }
  };
}

/** Fastify `preHandler` allowing access only if ALL checks succeed (SEC-019, SEC-022). */
export function requireAllPermissions<TReq extends FastifyRequestLike = FastifyRequestLike>(
  authorizer: Authorizer<TReq>,
  checks: readonly PermissionCheck[] | ((request: TReq) => readonly PermissionCheck[]),
  options?: Pick<FastifyGuardOptions<TReq>, "getPrincipal">,
): FastifyPreHandler<TReq> {
  const getPrincipal = options?.getPrincipal ?? defaultGetPrincipal;

  return async (request, reply) => {
    const principal = getPrincipal(request);
    if (!isAuthenticated(principal)) {
      reply.code(401).send({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const resolvedChecks = typeof checks === "function" ? checks(request) : checks;
      const allowed = await authorizer.canAll(principal, resolvedChecks, request);
      if (!allowed) {
        reply.code(403).send({ error: "FORBIDDEN" });
      }
    } catch (err) {
      handleGuardError(err, reply);
    }
  };
}

/** Fastify `preHandler` enforcing a role (direct or inherited) (SEC-019, SEC-022). */
export function requireRole<TReq extends FastifyRequestLike = FastifyRequestLike>(
  authorizer: Authorizer<TReq>,
  roleName: string,
  scopeOrOptions?: ((request: TReq) => AuthScope | undefined) | Pick<FastifyGuardOptions<TReq>, "getPrincipal" | "resolveScope">,
): FastifyPreHandler<TReq> {
  const opts = typeof scopeOrOptions === "function" ? { resolveScope: scopeOrOptions } : (scopeOrOptions ?? {});
  const getPrincipal = opts.getPrincipal ?? defaultGetPrincipal;

  return async (request, reply) => {
    const principal = getPrincipal(request);
    if (!isAuthenticated(principal)) {
      reply.code(401).send({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const allowed = await authorizer.hasRole(principal, roleName, {
        scope: opts.resolveScope?.(request),
        context: request,
      });
      if (!allowed) {
        reply.code(403).send({ error: "FORBIDDEN" });
      }
    } catch (err) {
      handleGuardError(err, reply);
    }
  };
}
