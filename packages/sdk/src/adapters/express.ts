import { EasyAuthSdkError } from "../errors.js";
import type { AuthPrincipal, JwtVerifier } from "../types.js";

export interface ExpressAuthRequestLike {
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  authPrincipal?: AuthPrincipal | undefined;
  user?: AuthPrincipal | undefined;
}

export interface ExpressAuthResponseLike {
  status(code: number): ExpressAuthResponseLike;
  json(body: { readonly error: string; readonly message: string }): unknown;
}

export type ExpressAuthNextLike = (err?: unknown) => void;

export interface ExpressAuthMiddlewareOptions {
  /** Also attach the verified `AuthPrincipal` to `req.user` (default true). */
  readonly attachToUser?: boolean | undefined;
}

function getAuthHeader(headers: ExpressAuthRequestLike["headers"]): string | undefined {
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === "authorization") {
      if (typeof v === "string") {
        return v;
      }
      if (Array.isArray(v) && v.length > 0 && typeof v[0] === "string") {
        return v[0];
      }
    }
  }
  return undefined;
}

/**
 * Express authentication middleware verifying Bearer JWTs via `@easy-auth/sdk`
 * and attaching `req.authPrincipal` (directly consumable by `@easy-auth/rbac`).
 */
export function createExpressAuthMiddleware(
  verifier: JwtVerifier,
  options: ExpressAuthMiddlewareOptions = {},
): (
  req: ExpressAuthRequestLike,
  res: ExpressAuthResponseLike,
  next: ExpressAuthNextLike,
) => Promise<void> {
  const attachToUser = options.attachToUser ?? true;

  return async (req, res, next) => {
    try {
      const principal = await verifier.verifyAuthorizationHeader(getAuthHeader(req.headers));
      req.authPrincipal = principal;
      if (attachToUser) {
        req.user = principal;
      }
      next();
    } catch (err) {
      if (err instanceof EasyAuthSdkError) {
        res.status(err.httpStatus).json(err.toPublicJSON());
        return;
      }
      res.status(401).json({
        error: "INVALID_TOKEN",
        message: "Authentication failed.",
      });
    }
  };
}
