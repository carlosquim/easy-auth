import { EasyAuthSdkError } from "../errors.js";
import type { AuthPrincipal, JwtVerifier } from "../types.js";

export type NextAuthOutcome =
  | { readonly authenticated: true; readonly principal: AuthPrincipal }
  | { readonly authenticated: false; readonly response: Response };

export type NextAuthenticatedHandler<TReq extends Request = Request, TRouteCtx = unknown> = (
  request: TReq,
  context: { readonly principal: AuthPrincipal; readonly routeContext: TRouteCtx },
) => Promise<Response> | Response;

/**
 * Verifies a Next.js App Router Route Handler / Server Action `Request` directly
 * inside the server boundary (defense-in-depth beyond `middleware.ts`).
 */
export async function authenticateNextRequest(
  verifier: JwtVerifier,
  request: Request,
): Promise<NextAuthOutcome> {
  try {
    const authHeader = request.headers.get("authorization") ?? undefined;
    const principal = await verifier.verifyAuthorizationHeader(authHeader);
    return { authenticated: true, principal };
  } catch (err) {
    if (err instanceof EasyAuthSdkError) {
      return {
        authenticated: false,
        response: Response.json(err.toPublicJSON(), { status: err.httpStatus }),
      };
    }
    return {
      authenticated: false,
      response: Response.json(
        { error: "INVALID_TOKEN", message: "Authentication failed." },
        { status: 401 },
      ),
    };
  }
}

/**
 * Wraps a Next.js App Router handler with mandatory Bearer JWT verification.
 */
export function withEasyAuth<TReq extends Request = Request, TRouteCtx = unknown>(
  verifier: JwtVerifier,
  handler: NextAuthenticatedHandler<TReq, TRouteCtx>,
): (request: TReq, routeContext: TRouteCtx) => Promise<Response> {
  return async (request, routeContext) => {
    const outcome = await authenticateNextRequest(verifier, request);
    if (!outcome.authenticated) {
      return outcome.response;
    }
    return handler(request, { principal: outcome.principal, routeContext });
  };
}
