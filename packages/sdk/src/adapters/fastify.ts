import { EasyAuthSdkError } from "../errors.js";
import type { AuthPrincipal, JwtVerifier } from "../types.js";

export interface FastifyAuthRequestLike {
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  authPrincipal?: AuthPrincipal | undefined;
  user?: AuthPrincipal | undefined;
}

export interface FastifyAuthReplyLike {
  code(statusCode: number): FastifyAuthReplyLike;
  send(payload: { readonly error: string; readonly message: string }): unknown;
}

export interface FastifyAuthHookOptions {
  /** Also attach the verified `AuthPrincipal` to `request.user` (default true). */
  readonly attachToUser?: boolean | undefined;
}

function getAuthHeader(headers: FastifyAuthRequestLike["headers"]): string | undefined {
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
 * Fastify `onRequest` / `preHandler` hook verifying Bearer JWTs and attaching
 * `request.authPrincipal` (directly consumable by `@easy-auth/rbac`).
 */
export function createFastifyAuthHook(
  verifier: JwtVerifier,
  options: FastifyAuthHookOptions = {},
): (request: FastifyAuthRequestLike, reply: FastifyAuthReplyLike) => Promise<void> {
  const attachToUser = options.attachToUser ?? true;

  return async (request, reply) => {
    try {
      const principal = await verifier.verifyAuthorizationHeader(getAuthHeader(request.headers));
      request.authPrincipal = principal;
      if (attachToUser) {
        request.user = principal;
      }
    } catch (err) {
      if (err instanceof EasyAuthSdkError) {
        reply.code(err.httpStatus).send(err.toPublicJSON());
        return;
      }
      reply.code(401).send({
        error: "INVALID_TOKEN",
        message: "Authentication failed.",
      });
    }
  };
}
