import { RbacResolutionError } from "../errors.js";
import type { AuthPrincipal, AuthScope, Authorizer, PermissionCheck } from "../types.js";

export interface ExpressRequestLike {
  readonly authPrincipal?: AuthPrincipal | null | undefined;
  readonly user?: AuthPrincipal | null | undefined;
  readonly params?: Readonly<Record<string, string | undefined>> | undefined;
}

export interface ExpressResponseLike {
  status(code: number): ExpressResponseLike;
  json(body: { readonly error: "UNAUTHENTICATED" | "FORBIDDEN" | "AUTHORIZATION_UNAVAILABLE" }): unknown;
}

export type ExpressNextLike = (err?: unknown) => void;

export type ExpressMiddleware<TReq extends ExpressRequestLike = ExpressRequestLike> = (
  req: TReq,
  res: ExpressResponseLike,
  next: ExpressNextLike,
) => Promise<void>;

export interface ExpressGuardOptions<TReq extends ExpressRequestLike = ExpressRequestLike> {
  readonly getPrincipal?: ((req: TReq) => AuthPrincipal | null | undefined) | undefined;
  readonly resolveScope?: ((req: TReq) => AuthScope | undefined) | undefined;
  readonly resolveResource?: ((req: TReq) => unknown) | undefined;
}

function defaultGetPrincipal(req: ExpressRequestLike): AuthPrincipal | null | undefined {
  return req.authPrincipal ?? req.user;
}

function isAuthenticated(principal: AuthPrincipal | null | undefined): principal is AuthPrincipal {
  return principal !== null && principal !== undefined && typeof principal.subject === "string" && principal.subject.length > 0;
}

function handleGuardError(err: unknown, res: ExpressResponseLike, next: ExpressNextLike): void {
  if (err instanceof RbacResolutionError) {
    res.status(503).json({ error: "AUTHORIZATION_UNAVAILABLE" });
    return;
  }
  next(err);
}

/**
 * Express middleware enforcing a single permission (SEC-019, SEC-022).
 * Never leaks role names or missing permission strings in HTTP 403 responses.
 */
export function requirePermission<TReq extends ExpressRequestLike = ExpressRequestLike>(
  authorizer: Authorizer<TReq>,
  permission: string,
  scopeOrOptions?: ((req: TReq) => AuthScope | undefined) | ExpressGuardOptions<TReq>,
): ExpressMiddleware<TReq> {
  const opts: ExpressGuardOptions<TReq> =
    typeof scopeOrOptions === "function" ? { resolveScope: scopeOrOptions } : (scopeOrOptions ?? {});
  const getPrincipal = opts.getPrincipal ?? defaultGetPrincipal;

  return async (req, res, next) => {
    const principal = getPrincipal(req);
    if (!isAuthenticated(principal)) {
      res.status(401).json({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const allowed = await authorizer.can(principal, permission, {
        scope: opts.resolveScope?.(req),
        resource: opts.resolveResource?.(req),
        context: req,
      });
      if (!allowed) {
        res.status(403).json({ error: "FORBIDDEN" });
        return;
      }
      next();
    } catch (err) {
      handleGuardError(err, res, next);
    }
  };
}

/** Express middleware allowing access if ANY of the checks succeed (SEC-019, SEC-022). */
export function requireAnyPermission<TReq extends ExpressRequestLike = ExpressRequestLike>(
  authorizer: Authorizer<TReq>,
  checks: readonly PermissionCheck[] | ((req: TReq) => readonly PermissionCheck[]),
  options?: Pick<ExpressGuardOptions<TReq>, "getPrincipal">,
): ExpressMiddleware<TReq> {
  const getPrincipal = options?.getPrincipal ?? defaultGetPrincipal;

  return async (req, res, next) => {
    const principal = getPrincipal(req);
    if (!isAuthenticated(principal)) {
      res.status(401).json({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const resolvedChecks = typeof checks === "function" ? checks(req) : checks;
      const allowed = await authorizer.canAny(principal, resolvedChecks, req);
      if (!allowed) {
        res.status(403).json({ error: "FORBIDDEN" });
        return;
      }
      next();
    } catch (err) {
      handleGuardError(err, res, next);
    }
  };
}

/** Express middleware allowing access only if ALL checks succeed (SEC-019, SEC-022). */
export function requireAllPermissions<TReq extends ExpressRequestLike = ExpressRequestLike>(
  authorizer: Authorizer<TReq>,
  checks: readonly PermissionCheck[] | ((req: TReq) => readonly PermissionCheck[]),
  options?: Pick<ExpressGuardOptions<TReq>, "getPrincipal">,
): ExpressMiddleware<TReq> {
  const getPrincipal = options?.getPrincipal ?? defaultGetPrincipal;

  return async (req, res, next) => {
    const principal = getPrincipal(req);
    if (!isAuthenticated(principal)) {
      res.status(401).json({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const resolvedChecks = typeof checks === "function" ? checks(req) : checks;
      const allowed = await authorizer.canAll(principal, resolvedChecks, req);
      if (!allowed) {
        res.status(403).json({ error: "FORBIDDEN" });
        return;
      }
      next();
    } catch (err) {
      handleGuardError(err, res, next);
    }
  };
}

/** Express middleware enforcing a role (direct or inherited) (SEC-019, SEC-022). */
export function requireRole<TReq extends ExpressRequestLike = ExpressRequestLike>(
  authorizer: Authorizer<TReq>,
  roleName: string,
  scopeOrOptions?: ((req: TReq) => AuthScope | undefined) | Pick<ExpressGuardOptions<TReq>, "getPrincipal" | "resolveScope">,
): ExpressMiddleware<TReq> {
  const opts = typeof scopeOrOptions === "function" ? { resolveScope: scopeOrOptions } : (scopeOrOptions ?? {});
  const getPrincipal = opts.getPrincipal ?? defaultGetPrincipal;

  return async (req, res, next) => {
    const principal = getPrincipal(req);
    if (!isAuthenticated(principal)) {
      res.status(401).json({ error: "UNAUTHENTICATED" });
      return;
    }

    try {
      const allowed = await authorizer.hasRole(principal, roleName, {
        scope: opts.resolveScope?.(req),
        context: req,
      });
      if (!allowed) {
        res.status(403).json({ error: "FORBIDDEN" });
        return;
      }
      next();
    } catch (err) {
      handleGuardError(err, res, next);
    }
  };
}
