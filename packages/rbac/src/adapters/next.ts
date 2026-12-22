import { RbacResolutionError } from "../errors.js";
import type { AuthPrincipal, AuthScope, Authorizer, PermissionCheck } from "../types.js";

export type NextGuardOutcome =
  | { readonly allowed: true; readonly principal: AuthPrincipal }
  | { readonly allowed: false; readonly response: Response };

export type NextRouteHandler<TReq extends Request = Request, TRouteCtx = unknown> = (
  request: TReq,
  context: { readonly principal: AuthPrincipal; readonly routeContext: TRouteCtx },
) => Promise<Response> | Response;

export interface NextGuardOptions<TReq extends Request = Request, TRouteCtx = unknown> {
  readonly getPrincipal: (request: TReq, routeContext: TRouteCtx) => Promise<AuthPrincipal | null | undefined> | AuthPrincipal | null | undefined;
  readonly resolveScope?: ((request: TReq, routeContext: TRouteCtx) => AuthScope | undefined) | undefined;
  readonly resolveResource?: ((request: TReq, routeContext: TRouteCtx) => unknown) | undefined;
}

function isAuthenticated(principal: AuthPrincipal | null | undefined): principal is AuthPrincipal {
  return principal !== null && principal !== undefined && typeof principal.subject === "string" && principal.subject.length > 0;
}

function errorResponse(status: 401 | 403 | 503, error: "UNAUTHENTICATED" | "FORBIDDEN" | "AUTHORIZATION_UNAVAILABLE"): Response {
  return Response.json({ error }, { status });
}

/**
 * Evaluates a permission check for Next.js Route Handlers / Server Actions (Web Standard `Request`/`Response`).
 * Returns generic `401`/`403`/`503` responses without leaking internal policy details (SEC-019, SEC-022).
 */
export async function authorizeNextRequest<TReq extends Request = Request>(
  authorizer: Authorizer<TReq>,
  request: TReq,
  principal: AuthPrincipal | null | undefined,
  permission: string,
  options?: { readonly scope?: AuthScope | undefined; readonly resource?: unknown },
): Promise<NextGuardOutcome> {
  if (!isAuthenticated(principal)) {
    return { allowed: false, response: errorResponse(401, "UNAUTHENTICATED") };
  }

  try {
    const allowed = await authorizer.can(principal, permission, {
      scope: options?.scope,
      resource: options?.resource,
      context: request,
    });
    if (!allowed) {
      return { allowed: false, response: errorResponse(403, "FORBIDDEN") };
    }
    return { allowed: true, principal };
  } catch (err) {
    if (err instanceof RbacResolutionError) {
      return { allowed: false, response: errorResponse(503, "AUTHORIZATION_UNAVAILABLE") };
    }
    throw err;
  }
}

/** Wraps a Next.js App Router handler with a permission check (SEC-019, SEC-022). */
export function withPermission<TReq extends Request = Request, TRouteCtx = unknown>(
  authorizer: Authorizer<TReq>,
  permission: string,
  options: NextGuardOptions<TReq, TRouteCtx>,
  handler: NextRouteHandler<TReq, TRouteCtx>,
): (request: TReq, routeContext: TRouteCtx) => Promise<Response> {
  return async (request, routeContext) => {
    const principal = await options.getPrincipal(request, routeContext);
    const outcome = await authorizeNextRequest(authorizer, request, principal, permission, {
      scope: options.resolveScope?.(request, routeContext),
      resource: options.resolveResource?.(request, routeContext),
    });
    if (!outcome.allowed) {
      return outcome.response;
    }
    return handler(request, { principal: outcome.principal, routeContext });
  };
}

/** Wraps a Next.js App Router handler allowing access if ANY check succeeds (SEC-019, SEC-022). */
export function withAnyPermission<TReq extends Request = Request, TRouteCtx = unknown>(
  authorizer: Authorizer<TReq>,
  checks: readonly PermissionCheck[] | ((request: TReq, routeContext: TRouteCtx) => readonly PermissionCheck[]),
  options: Pick<NextGuardOptions<TReq, TRouteCtx>, "getPrincipal">,
  handler: NextRouteHandler<TReq, TRouteCtx>,
): (request: TReq, routeContext: TRouteCtx) => Promise<Response> {
  return async (request, routeContext) => {
    const principal = await options.getPrincipal(request, routeContext);
    if (!isAuthenticated(principal)) {
      return errorResponse(401, "UNAUTHENTICATED");
    }
    try {
      const resolvedChecks = typeof checks === "function" ? checks(request, routeContext) : checks;
      const allowed = await authorizer.canAny(principal, resolvedChecks, request);
      if (!allowed) {
        return errorResponse(403, "FORBIDDEN");
      }
    } catch (err) {
      if (err instanceof RbacResolutionError) {
        return errorResponse(503, "AUTHORIZATION_UNAVAILABLE");
      }
      throw err;
    }
    return handler(request, { principal, routeContext });
  };
}

/** Wraps a Next.js App Router handler enforcing a role (direct or inherited) (SEC-019, SEC-022). */
export function withRole<TReq extends Request = Request, TRouteCtx = unknown>(
  authorizer: Authorizer<TReq>,
  roleName: string,
  options: Pick<NextGuardOptions<TReq, TRouteCtx>, "getPrincipal" | "resolveScope">,
  handler: NextRouteHandler<TReq, TRouteCtx>,
): (request: TReq, routeContext: TRouteCtx) => Promise<Response> {
  return async (request, routeContext) => {
    const principal = await options.getPrincipal(request, routeContext);
    if (!isAuthenticated(principal)) {
      return errorResponse(401, "UNAUTHENTICATED");
    }
    try {
      const allowed = await authorizer.hasRole(principal, roleName, {
        scope: options.resolveScope?.(request, routeContext),
        context: request,
      });
      if (!allowed) {
        return errorResponse(403, "FORBIDDEN");
      }
    } catch (err) {
      if (err instanceof RbacResolutionError) {
        return errorResponse(503, "AUTHORIZATION_UNAVAILABLE");
      }
      throw err;
    }
    return handler(request, { principal, routeContext });
  };
}
