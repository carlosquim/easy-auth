import {
  EasyAuthEngine,
  EasyAuthError,
  isEasyAuthError,
  isValidPkceChallengeSyntax,
  type AppConfig,
  type OidcProvider,
} from "@easy-auth/core";
import { Hono, type Context } from "hono";
import { createLocalJWKSet, jwtVerify } from "jose";
import { z } from "zod";
import { HOSTED_LOGIN_CSP, renderHostedLoginCss, renderHostedLoginHtml } from "./login-page.js";
import {
  MemoryRateLimiter,
  applyBaselineSecurityHeaders,
  applyStrictCorsHeaders,
  assertCookieCsrf,
  clearCookieHeader,
  extractClientIp,
  parseCookieHeader,
  resolveCookieSpec,
  serializeCookie,
} from "./security.js";
import type { ServiceOptions } from "./types.js";

const tokenExchangeBodySchema = z.object({
  code: z.string().min(1),
  redirect_uri: z.string().min(1),
  code_verifier: z.string().min(1).optional(),
});

const refreshBodySchema = z.object({
  refreshToken: z.string().min(1).optional(),
});

function parseProviderParam(raw: string | undefined): OidcProvider | undefined {
  if (raw === undefined || raw.length === 0) {
    return undefined;
  }
  if (raw === "google" || raw === "microsoft") {
    return raw;
  }
  throw new EasyAuthError({
    code: "PROVIDER_NOT_ENABLED",
    httpStatus: 400,
    publicMessage: "Unsupported identity provider.",
  });
}

function getBearerToken(header: string | undefined): string | null {
  if (header === undefined) {
    return null;
  }
  const idx = header.indexOf(" ");
  if (idx <= 0 || header.slice(0, idx).toLowerCase() !== "bearer") {
    return null;
  }
  const token = header.slice(idx + 1).trim();
  return token.length > 0 ? token : null;
}

/**
 * Builds the Hono HTTP application for `@easy-auth/service`, supporting both
 * single-app sidecar mode (`/auth/*`) and multi-app registry mode (`/apps/:appId/auth/*`).
 */
export function createEasyAuthApp(options: ServiceOptions): Hono {
  if (options.mode === "single-app" && (options.defaultAppId === undefined || options.defaultAppId.length === 0)) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "defaultAppId is required when mode is single-app.",
    });
  }

  const nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const rateLimiter = options.rateLimiter ?? new MemoryRateLimiter(nowSeconds);
  const trustProxy = options.trustProxy ?? false;
  const rateLimits = {
    loginMaxPerWindow: options.rateLimitPolicy?.loginMaxPerWindow ?? 30,
    tokenMaxPerWindow: options.rateLimitPolicy?.tokenMaxPerWindow ?? 30,
    refreshMaxPerWindow: options.rateLimitPolicy?.refreshMaxPerWindow ?? 60,
    windowSeconds: options.rateLimitPolicy?.windowSeconds ?? 60,
  } as const;

  const engine = new EasyAuthEngine({
    appConfigProvider: options.appConfigProvider,
    store: options.store,
    fetchImpl: options.fetchImpl,
    auditLogger: options.auditLogger,
    nowSeconds,
  });

  const app = new Hono();

  app.use("*", async (c, next) => {
    const isHttps = c.req.url.startsWith("https://") || c.req.header("x-forwarded-proto") === "https";
    await next();
    applyBaselineSecurityHeaders(c, isHttps);
  });

  app.get("/healthz", (c) => {
    return c.json({ status: "ok", mode: options.mode }, 200);
  });

  const enforceRateLimit = async (
    c: Context,
    appId: string,
    bucket: "login" | "token" | "refresh",
    limit: number,
  ): Promise<Response | null> => {
    const ip = extractClientIp(c, trustProxy);
    const result = await rateLimiter.consume(`${bucket}:${appId}:${ip}`, limit, rateLimits.windowSeconds);
    if (!result.allowed) {
      c.header("Retry-After", String(result.resetAfterSeconds));
      return c.json({ error: "RATE_LIMITED", message: "Too many authentication requests." }, 429);
    }
    return null;
  };

  const sendErrorJson = (c: Context, err: unknown): Response => {
    if (isEasyAuthError(err)) {
      return c.json(err.toPublicJSON(), err.httpStatus as 400);
    }
    return c.json({ error: "INTERNAL_ERROR", message: "Internal authentication error." }, 500);
  };

  const registerAppRoutes = (
    authPrefix: string,
    jwksPath: string,
    resolveAppId: (c: Context) => string,
    resolveConcreteAuthPrefix: (appId: string) => string,
  ): void => {
    app.get(jwksPath, async (c) => {
      try {
        const appId = resolveAppId(c);
        const jwks = await engine.getJwks(appId);
        c.header("Cache-Control", "public, max-age=300");
        return c.json(jwks, 200);
      } catch (err) {
        return sendErrorJson(c, err);
      }
    });

    app.get(`${authPrefix}/assets/login.css`, async (c) => {
      try {
        const appId = resolveAppId(c);
        const appConfig = await engine.getAppConfig(appId);
        c.header("Content-Type", "text/css; charset=utf-8");
        c.header("Cache-Control", "private, max-age=300");
        return c.body(renderHostedLoginCss(appConfig), 200);
      } catch (err) {
        return sendErrorJson(c, err);
      }
    });

    app.get(`${authPrefix}/login`, async (c) => {
      try {
        const appId = resolveAppId(c);
        const limited = await enforceRateLimit(c, appId, "login", rateLimits.loginMaxPerWindow);
        if (limited !== null) {
          return limited;
        }

        const appConfig = await engine.getAppConfig(appId);
        const concretePrefix = resolveConcreteAuthPrefix(appId);
        const provider = parseProviderParam(c.req.query("provider"));
        const redirectUri = c.req.query("redirect_uri");
        const codeChallenge = c.req.query("code_challenge");
        const codeChallengeMethod = c.req.query("code_challenge_method");
        const spaState = c.req.query("state");

        if (redirectUri === undefined || !appConfig.redirectUris.includes(redirectUri)) {
          throw new EasyAuthError({
            code: "INVALID_REDIRECT_URI",
            httpStatus: 400,
            publicMessage: "The specified redirect_uri is not allowed for this application.",
          });
        }

        const requireSpaPkce = appConfig.tokens.requireSpaPkce ?? true;
        if (requireSpaPkce) {
          if (
            codeChallengeMethod !== "S256" ||
            codeChallenge === undefined ||
            !isValidPkceChallengeSyntax(codeChallenge)
          ) {
            throw new EasyAuthError({
              code: "INVALID_PKCE",
              httpStatus: 400,
              publicMessage: "A valid S256 code_challenge is required.",
            });
          }
        }

        // Hosted Login Page when provider is omitted (SEC-007)
        if (provider === undefined) {
          c.header("Content-Security-Policy", HOSTED_LOGIN_CSP);
          c.header("X-Frame-Options", "DENY");
          return c.html(
            renderHostedLoginHtml({
              appConfig,
              authPrefix: concretePrefix,
              redirectUri,
              codeChallenge,
              codeChallengeMethod,
              state: spaState,
            }),
            200,
          );
        }

        // Headless direct redirect
        const issuerOrigin = new URL(appConfig.issuer).origin;
        const upstreamRedirectUri = `${issuerOrigin}${concretePrefix}/callback`;
        const start = await engine.startLogin(appId, {
          provider,
          upstreamRedirectUri,
          appRedirectUri: redirectUri,
          spaCodeChallenge: codeChallenge,
          spaCodeChallengeMethod: codeChallengeMethod,
          spaState,
        });

        const cookieSpec = resolveCookieSpec(appConfig, concretePrefix);
        c.header(
          "Set-Cookie",
          serializeCookie({
            name: cookieSpec.txCookieName,
            value: start.txSecret,
            path: cookieSpec.txCookiePath,
            maxAgeSeconds: 600,
            secure: cookieSpec.secure,
          }),
        );
        return c.redirect(start.authorizeUrl, 302);
      } catch (err) {
        return sendErrorJson(c, err);
      }
    });

    const handleCallbackRoute = async (c: Context): Promise<Response> => {
      const appId = resolveAppId(c);
      let appConfig: AppConfig;
      try {
        appConfig = await engine.getAppConfig(appId);
      } catch (err) {
        return sendErrorJson(c, err);
      }

      const concretePrefix = resolveConcreteAuthPrefix(appId);
      const cookieSpec = resolveCookieSpec(appConfig, concretePrefix);
      const txSecret = parseCookieHeader(c.req.header("cookie"), cookieSpec.txCookieName);
      c.header(
        "Set-Cookie",
        clearCookieHeader(cookieSpec.txCookieName, cookieSpec.txCookiePath, cookieSpec.secure),
      );

      const providerParam = c.req.param("provider");
      try {
        const provider = parseProviderParam(providerParam);
        const queryUrl = new URL(c.req.url);
        const result = await engine.completeCallback(appId, {
          provider,
          txSecret,
          callbackParams: queryUrl.searchParams,
        });
        return c.redirect(result.redirectUrl, 302);
      } catch (err) {
        if (isEasyAuthError(err) && err.callbackContext !== undefined && err.oauthError !== undefined) {
          const safeRedirect = new URL(err.callbackContext.appRedirectUri);
          safeRedirect.searchParams.set("error", err.oauthError);
          if (err.callbackContext.spaState !== undefined) {
            safeRedirect.searchParams.set("state", err.callbackContext.spaState);
          }
          return c.redirect(safeRedirect.href, 302);
        }
        return sendErrorJson(c, err);
      }
    };

    app.get(`${authPrefix}/callback`, handleCallbackRoute);
    app.get(`${authPrefix}/callback/:provider`, handleCallbackRoute);

    // Strict CORS preflight for token / refresh / logout routes (SEC-014)
    for (const corsRoute of ["/token", "/refresh", "/logout", "/logout-all"]) {
      app.options(`${authPrefix}${corsRoute}`, async (c) => {
        try {
          const appId = resolveAppId(c);
          const appConfig = await engine.getAppConfig(appId);
          applyStrictCorsHeaders(c, appConfig);
          return c.body(null, 204);
        } catch (err) {
          return sendErrorJson(c, err);
        }
      });
    }

    app.post(`${authPrefix}/token`, async (c) => {
      try {
        const appId = resolveAppId(c);
        const appConfig = await engine.getAppConfig(appId);
        applyStrictCorsHeaders(c, appConfig);

        const limited = await enforceRateLimit(c, appId, "token", rateLimits.tokenMaxPerWindow);
        if (limited !== null) {
          return limited;
        }

        let rawJson: unknown;
        try {
          rawJson = await c.req.json();
        } catch {
          throw new EasyAuthError({
            code: "INVALID_GRANT",
            httpStatus: 400,
            publicMessage: "Invalid JSON request body.",
          });
        }

        const parsed = tokenExchangeBodySchema.safeParse(rawJson);
        if (!parsed.success) {
          throw new EasyAuthError({
            code: "INVALID_GRANT",
            httpStatus: 400,
            publicMessage: "Invalid token exchange payload.",
          });
        }

        const result = await engine.exchangeAuthCode(appId, {
          code: parsed.data.code,
          redirectUri: parsed.data.redirect_uri,
          codeVerifier: parsed.data.code_verifier,
        });

        const transport = appConfig.tokens.refreshTransport ?? "cookie";
        if (transport === "cookie") {
          const concretePrefix = resolveConcreteAuthPrefix(appId);
          const cookieSpec = resolveCookieSpec(appConfig, concretePrefix);
          const refreshTtl = appConfig.tokens.refreshIdleTtlSeconds ?? 604_800;
          c.header(
            "Set-Cookie",
            serializeCookie({
              name: cookieSpec.refreshCookieName,
              value: result.refreshToken,
              path: cookieSpec.refreshCookiePath,
              maxAgeSeconds: refreshTtl,
              secure: cookieSpec.secure,
            }),
          );
          return c.json(
            {
              accessToken: result.accessToken,
              tokenType: result.tokenType,
              expiresIn: result.expiresIn,
              user: result.user,
            },
            200,
          );
        }

        return c.json(
          {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresIn: result.expiresIn,
            refreshToken: result.refreshToken,
            user: result.user,
          },
          200,
        );
      } catch (err) {
        return sendErrorJson(c, err);
      }
    });

    app.post(`${authPrefix}/refresh`, async (c) => {
      const appId = resolveAppId(c);
      let appConfig: AppConfig;
      try {
        appConfig = await engine.getAppConfig(appId);
        applyStrictCorsHeaders(c, appConfig);
      } catch (err) {
        return sendErrorJson(c, err);
      }

      const concretePrefix = resolveConcreteAuthPrefix(appId);
      const cookieSpec = resolveCookieSpec(appConfig, concretePrefix);
      const transport = appConfig.tokens.refreshTransport ?? "cookie";

      try {
        const limited = await enforceRateLimit(c, appId, "refresh", rateLimits.refreshMaxPerWindow);
        if (limited !== null) {
          return limited;
        }

        let presentedRefreshToken: string | undefined;
        if (transport === "cookie") {
          assertCookieCsrf(c, appConfig);
          presentedRefreshToken = parseCookieHeader(c.req.header("cookie"), cookieSpec.refreshCookieName);
        } else {
          const rawJson: unknown = await c.req.json().catch(() => ({}));
          const parsed = refreshBodySchema.safeParse(rawJson);
          if (parsed.success) {
            presentedRefreshToken = parsed.data.refreshToken;
          }
        }

        const result = await engine.refreshSession(appId, presentedRefreshToken ?? "");
        if (transport === "cookie") {
          const refreshTtl = appConfig.tokens.refreshIdleTtlSeconds ?? 604_800;
          c.header(
            "Set-Cookie",
            serializeCookie({
              name: cookieSpec.refreshCookieName,
              value: result.refreshToken,
              path: cookieSpec.refreshCookiePath,
              maxAgeSeconds: refreshTtl,
              secure: cookieSpec.secure,
            }),
          );
          return c.json(
            {
              accessToken: result.accessToken,
              tokenType: result.tokenType,
              expiresIn: result.expiresIn,
              user: result.user,
            },
            200,
          );
        }

        return c.json(
          {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresIn: result.expiresIn,
            refreshToken: result.refreshToken,
            user: result.user,
          },
          200,
        );
      } catch (err) {
        if (
          transport === "cookie" &&
          isEasyAuthError(err) &&
          (err.code === "INVALID_REFRESH_TOKEN" ||
            err.code === "SESSION_REVOKED" ||
            err.code === "SESSION_EXPIRED" ||
            err.code === "TOKEN_REUSE_DETECTED" ||
            err.code === "USER_DISABLED")
        ) {
          c.header(
            "Set-Cookie",
            clearCookieHeader(cookieSpec.refreshCookieName, cookieSpec.refreshCookiePath, cookieSpec.secure),
          );
        }
        return sendErrorJson(c, err);
      }
    });

    app.post(`${authPrefix}/logout`, async (c) => {
      try {
        const appId = resolveAppId(c);
        const appConfig = await engine.getAppConfig(appId);
        applyStrictCorsHeaders(c, appConfig);
        const concretePrefix = resolveConcreteAuthPrefix(appId);
        const cookieSpec = resolveCookieSpec(appConfig, concretePrefix);
        const transport = appConfig.tokens.refreshTransport ?? "cookie";

        let presentedRefreshToken = "";
        if (transport === "cookie") {
          assertCookieCsrf(c, appConfig);
          presentedRefreshToken = parseCookieHeader(c.req.header("cookie"), cookieSpec.refreshCookieName) ?? "";
          c.header(
            "Set-Cookie",
            clearCookieHeader(cookieSpec.refreshCookieName, cookieSpec.refreshCookiePath, cookieSpec.secure),
          );
        } else {
          const rawJson: unknown = await c.req.json().catch(() => ({}));
          const parsed = refreshBodySchema.safeParse(rawJson);
          if (parsed.success && parsed.data.refreshToken !== undefined) {
            presentedRefreshToken = parsed.data.refreshToken;
          }
        }

        await engine.logout(appId, presentedRefreshToken);
        return c.body(null, 204);
      } catch (err) {
        return sendErrorJson(c, err);
      }
    });

    app.post(`${authPrefix}/logout-all`, async (c) => {
      try {
        const appId = resolveAppId(c);
        const appConfig = await engine.getAppConfig(appId);
        applyStrictCorsHeaders(c, appConfig);

        const token = getBearerToken(c.req.header("authorization"));
        if (token === null) {
          throw new EasyAuthError({
            code: "INVALID_TOKEN",
            httpStatus: 401,
            publicMessage: "Missing Bearer access token.",
          });
        }

        const jwks = await engine.getJwks(appId);
        let subject: string;
        try {
          const verified = await jwtVerify(token, createLocalJWKSet({ keys: [...jwks.keys] }), {
            algorithms: ["EdDSA", "RS256"],
            issuer: appConfig.issuer,
            audience: appConfig.appId,
            typ: "at+jwt",
            currentDate: new Date(nowSeconds() * 1000),
          });
          if (typeof verified.payload.sub !== "string" || verified.payload.sub.length === 0) {
            throw new Error("Missing sub");
          }
          subject = verified.payload.sub;
        } catch (cause) {
          throw new EasyAuthError({
            code: "INVALID_TOKEN",
            httpStatus: 401,
            publicMessage: "Invalid or expired access token.",
            cause,
          });
        }

        await engine.logoutAll(appId, subject);

        if ((appConfig.tokens.refreshTransport ?? "cookie") === "cookie") {
          const concretePrefix = resolveConcreteAuthPrefix(appId);
          const cookieSpec = resolveCookieSpec(appConfig, concretePrefix);
          c.header(
            "Set-Cookie",
            clearCookieHeader(cookieSpec.refreshCookieName, cookieSpec.refreshCookiePath, cookieSpec.secure),
          );
        }

        return c.body(null, 204);
      } catch (err) {
        return sendErrorJson(c, err);
      }
    });
  };

  if (options.mode === "single-app") {
    const fixedAppId = options.defaultAppId!;
    registerAppRoutes(
      "/auth",
      "/.well-known/jwks.json",
      () => fixedAppId,
      () => "/auth",
    );
  } else {
    registerAppRoutes(
      "/apps/:appId/auth",
      "/apps/:appId/.well-known/jwks.json",
      (c) => c.req.param("appId") ?? "",
      (appId) => `/apps/${encodeURIComponent(appId)}/auth`,
    );
  }

  return app;
}
