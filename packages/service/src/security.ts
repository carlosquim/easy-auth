import { EasyAuthError, type AppConfig } from "@easy-auth/core";
import type { Context } from "hono";
import type { RateLimitResult, RateLimiter } from "./types.js";

const COOKIE_VALUE_RE = /^[A-Za-z0-9\-_]+$/;

export interface CookieSpec {
  readonly txCookieName: string;
  readonly txCookiePath: string;
  readonly refreshCookieName: string;
  readonly refreshCookiePath: string;
  readonly secure: boolean;
}

export function resolveCookieSpec(appConfig: AppConfig, authPrefix: string): CookieSpec {
  const isHttpsIssuer = appConfig.issuer.startsWith("https://");
  const secure = isHttpsIssuer || appConfig.allowInsecureLocalDev !== true;
  // `__Host-` prefix strictly requires Secure + Path=/ (no Domain) per RFC 6265bis
  const useHostPrefix = secure && authPrefix === "/auth";

  return {
    txCookieName: useHostPrefix ? "__Host-easy_auth_tx" : "easy_auth_tx",
    txCookiePath: useHostPrefix ? "/" : authPrefix,
    refreshCookieName: useHostPrefix ? "__Host-easy_auth_rt" : "easy_auth_rt",
    refreshCookiePath: useHostPrefix ? "/" : authPrefix,
    secure,
  };
}

export function parseCookieHeader(header: string | undefined, targetName: string): string | undefined {
  if (header === undefined || header.length === 0) {
    return undefined;
  }
  const parts = header.split(";");
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    if (name === targetName) {
      const value = part.slice(eqIdx + 1).trim();
      return COOKIE_VALUE_RE.test(value) ? value : undefined;
    }
  }
  return undefined;
}

export function serializeCookie(params: {
  readonly name: string;
  readonly value: string;
  readonly path: string;
  readonly maxAgeSeconds: number;
  readonly secure: boolean;
}): string {
  const segments = [
    `${params.name}=${params.value}`,
    `Path=${params.path}`,
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.max(0, Math.floor(params.maxAgeSeconds))}`,
  ];
  if (params.secure) {
    segments.push("Secure");
  }
  return segments.join("; ");
}

export function clearCookieHeader(name: string, path: string, secure: boolean): string {
  return serializeCookie({
    name,
    value: "",
    path,
    maxAgeSeconds: 0,
    secure,
  });
}

/** Applies baseline security headers to every HTTP response (SEC-007, SEC-022). */
export function applyBaselineSecurityHeaders(c: Context, isHttps: boolean): void {
  c.header("X-Content-Type-Options", "nosniff");
  c.header("X-Frame-Options", "DENY");
  c.header("Referrer-Policy", "no-referrer");
  c.header("Cache-Control", "no-store");
  if (isHttps) {
    c.header("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  }
}

/**
 * Applies strict credentialed CORS headers ONLY for exact `appConfig.allowedOrigins` matches.
 * Never emits `Access-Control-Allow-Origin: *` with credentials (SEC-014).
 */
export function applyStrictCorsHeaders(c: Context, appConfig: AppConfig): boolean {
  const origin = c.req.header("origin");
  if (origin === undefined || origin === "null") {
    return false;
  }
  if (!appConfig.allowedOrigins.includes(origin)) {
    return false;
  }
  c.header("Access-Control-Allow-Origin", origin);
  c.header("Access-Control-Allow-Credentials", "true");
  c.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  c.header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-EasyAuth-CSRF");
  c.header("Vary", "Origin");
  return true;
}

/**
 * Enforces RFC 9700 + Fetch Metadata + Custom Header CSRF protection on cookie endpoints (SEC-014).
 */
export function assertCookieCsrf(c: Context, appConfig: AppConfig): void {
  const contentType = c.req.header("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("application/json")) {
    throw new EasyAuthError({
      code: "CSRF_REJECTED",
      httpStatus: 403,
      publicMessage: "Content-Type application/json is required.",
    });
  }

  const csrfHeader = c.req.header("x-easyauth-csrf");
  if (csrfHeader !== "1") {
    throw new EasyAuthError({
      code: "CSRF_REJECTED",
      httpStatus: 403,
      publicMessage: "Missing required CSRF header.",
    });
  }

  const origin = c.req.header("origin");
  const secFetchSite = c.req.header("sec-fetch-site")?.toLowerCase();

  if (origin === "null") {
    throw new EasyAuthError({
      code: "CSRF_REJECTED",
      httpStatus: 403,
      publicMessage: "Untrusted null origin rejected.",
    });
  }

  if (origin !== undefined) {
    if (!appConfig.allowedOrigins.includes(origin)) {
      throw new EasyAuthError({
        code: "CSRF_REJECTED",
        httpStatus: 403,
        publicMessage: "Request origin is not permitted.",
      });
    }
    return;
  }

  // If browser omitted Origin on POST, only allow explicit same-origin Fetch Metadata
  if (secFetchSite !== "same-origin") {
    throw new EasyAuthError({
      code: "CSRF_REJECTED",
      httpStatus: 403,
      publicMessage: "Missing trusted Origin header.",
    });
  }
}

export function extractClientIp(c: Context, trustProxy: boolean): string {
  if (trustProxy) {
    const xff = c.req.header("x-forwarded-for");
    if (xff !== undefined && xff.length > 0) {
      const first = xff.split(",")[0]?.trim();
      if (first !== undefined && first.length > 0) {
        return first;
      }
    }
  }
  const realIp = c.req.header("x-real-ip");
  if (trustProxy && realIp !== undefined && realIp.trim().length > 0) {
    return realIp.trim();
  }
  return "local";
}

/**
 * In-memory fixed-window rate limiter with bounded cardinality pruning for single-instance sidecars.
 */
export class MemoryRateLimiter implements RateLimiter {
  private readonly buckets = new Map<string, { count: number; expiresAt: number }>();
  private readonly nowSeconds: () => number;

  public constructor(nowSeconds: () => number = () => Math.floor(Date.now() / 1000)) {
    this.nowSeconds = nowSeconds;
  }

  public async consume(key: string, limit: number, windowSeconds: number): Promise<RateLimitResult> {
    const now = this.nowSeconds();
    if (this.buckets.size > 10_000) {
      for (const [k, v] of this.buckets.entries()) {
        if (v.expiresAt <= now) {
          this.buckets.delete(k);
        }
      }
    }

    const existing = this.buckets.get(key);
    if (existing === undefined || existing.expiresAt <= now) {
      const expiresAt = now + windowSeconds;
      this.buckets.set(key, { count: 1, expiresAt });
      return {
        allowed: true,
        remaining: Math.max(0, limit - 1),
        resetAfterSeconds: windowSeconds,
      };
    }

    existing.count += 1;
    const resetAfterSeconds = Math.max(1, existing.expiresAt - now);
    return {
      allowed: existing.count <= limit,
      remaining: Math.max(0, limit - existing.count),
      resetAfterSeconds,
    };
  }
}
