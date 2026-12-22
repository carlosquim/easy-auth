import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { sanitizeAppClaims, validationWebhookResponseSchema } from "./config.js";
import { randomBase64Url, signWebhookPayload } from "./crypto.js";
import { EasyAuthError, isEasyAuthError } from "./errors.js";
import type {
  AppConfig,
  AuditLogger,
  FetchLike,
  UserValidationResult,
  ValidationWebhookRequest,
  VerifiedIdentity,
} from "./types.js";

export type DnsLookupFn = (hostname: string) => Promise<readonly { readonly address: string; readonly family: number }[]>;

export interface ValidationExecutionOptions {
  readonly fetchImpl?: FetchLike | undefined;
  readonly dnsLookup?: DnsLookupFn | undefined;
  readonly auditLogger?: AuditLogger | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

function isLocalhostHostname(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return clean === "localhost" || clean === "127.0.0.1" || clean === "::1";
}

function parseIpv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let value = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255 || part === "") {
      return null;
    }
    value = (value << 8) | n;
  }
  return value >>> 0;
}

/** Checks whether an IPv4 or IPv6 address belongs to loopback, link-local, metadata, or private ranges (SEC-018). */
export function isRestrictedIpAddress(rawIp: string): { restricted: boolean; isLoopback: boolean } {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (ip === "::1" || ip === "::" || ip === "0:0:0:0:0:0:0:1" || ip === "0:0:0:0:0:0:0:0") {
    return { restricted: true, isLoopback: ip.endsWith("1") };
  }

  // Handle IPv4-mapped IPv6 addresses (`::ffff:169.254.169.254` or hex `::ffff:a9fe:a9fe`)
  if (ip.startsWith("::ffff:")) {
    const suffix = ip.slice("::ffff:".length);
    if (isIP(suffix) === 4) {
      return isRestrictedIpAddress(suffix);
    }
    const hexParts = suffix.split(":");
    if (hexParts.length === 2) {
      const hi = Number.parseInt(hexParts[0]!, 16);
      const lo = Number.parseInt(hexParts[1]!, 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isRestrictedIpAddress(ipv4);
      }
    }
  }

  const family = isIP(ip);
  if (family === 4) {
    const num = parseIpv4ToInt(ip);
    if (num === null) {
      return { restricted: true, isLoopback: false };
    }
    const inCidr = (baseIp: string, maskBits: number): boolean => {
      const base = parseIpv4ToInt(baseIp)!;
      const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
      return (num & mask) === (base & mask);
    };
    const isLoopback = inCidr("127.0.0.0", 8);
    const restricted =
      isLoopback ||
      inCidr("0.0.0.0", 8) ||
      inCidr("10.0.0.0", 8) ||
      inCidr("100.64.0.0", 10) ||
      inCidr("169.254.0.0", 16) ||
      inCidr("172.16.0.0", 12) ||
      inCidr("192.168.0.0", 16) ||
      inCidr("224.0.0.0", 4);
    return { restricted, isLoopback };
  }

  if (family === 6) {
    // Unique local (fc00::/7) and link-local (fe80::/10)
    const firstWord = Number.parseInt(ip.split(":")[0] ?? "0", 16);
    const isUniqueLocal = (firstWord & 0xfe00) === 0xfc00;
    const isLinkLocal = (firstWord & 0xffc0) === 0xfe80;
    return { restricted: isUniqueLocal || isLinkLocal, isLoopback: false };
  }

  return { restricted: true, isLoopback: false };
}

async function assertSafeWebhookTarget(
  rawUrl: string,
  options: {
    readonly blockPrivateIps: boolean;
    readonly allowInsecureLocalHttp: boolean;
    readonly skipDnsLookup: boolean;
    readonly dnsLookup: DnsLookupFn;
  },
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new EasyAuthError({
      code: "VALIDATION_UNAVAILABLE",
      httpStatus: 503,
      publicMessage: "Invalid validation webhook URL.",
      oauthError: "validation_unavailable",
    });
  }

  const localhostHost = isLocalhostHostname(parsed.hostname);
  if (parsed.protocol !== "https:" && !(options.allowInsecureLocalHttp && localhostHost)) {
    throw new EasyAuthError({
      code: "SSRF_BLOCKED",
      httpStatus: 503,
      publicMessage: "Validation webhook requires HTTPS.",
      oauthError: "validation_unavailable",
    });
  }

  if (!options.blockPrivateIps) {
    return parsed;
  }

  const cleanHost = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isIP(cleanHost) !== 0) {
    const check = isRestrictedIpAddress(cleanHost);
    if (check.restricted && !(options.allowInsecureLocalHttp && check.isLoopback)) {
      throw new EasyAuthError({
        code: "SSRF_BLOCKED",
        httpStatus: 503,
        publicMessage: "Validation webhook target IP is prohibited.",
        oauthError: "validation_unavailable",
      });
    }
    return parsed;
  }

  if (localhostHost) {
    if (!options.allowInsecureLocalHttp) {
      throw new EasyAuthError({
        code: "SSRF_BLOCKED",
        httpStatus: 503,
        publicMessage: "Localhost webhook target requires allowInsecureLocalHttp.",
        oauthError: "validation_unavailable",
      });
    }
    return parsed;
  }

  if (options.skipDnsLookup) {
    return parsed;
  }

  let addresses: readonly { readonly address: string; readonly family: number }[];
  try {
    addresses = await options.dnsLookup(cleanHost);
  } catch (cause) {
    throw new EasyAuthError({
      code: "VALIDATION_UNAVAILABLE",
      httpStatus: 503,
      publicMessage: "Validation service could not be reached.",
      oauthError: "validation_unavailable",
      cause,
    });
  }

  if (addresses.length === 0) {
    throw new EasyAuthError({
      code: "VALIDATION_UNAVAILABLE",
      httpStatus: 503,
      publicMessage: "Validation service could not be resolved.",
      oauthError: "validation_unavailable",
    });
  }

  for (const entry of addresses) {
    const check = isRestrictedIpAddress(entry.address);
    if (check.restricted) {
      throw new EasyAuthError({
        code: "SSRF_BLOCKED",
        httpStatus: 503,
        publicMessage: "Validation webhook resolved to a prohibited IP range.",
        oauthError: "validation_unavailable",
      });
    }
  }

  return parsed;
}

/**
 * Runs optional per-app backend user validation (`disabled` | `adapter` | `webhook`).
 * Strictly fail-closed on errors, timeouts, redirects, schema violations, or `enabled !== true` (SEC-016).
 */
export async function runUserValidation(
  appConfig: AppConfig,
  event: "login" | "refresh",
  identity: VerifiedIdentity,
  execOptions: ValidationExecutionOptions = {},
): Promise<UserValidationResult> {
  const cfg = appConfig.validation;
  if (cfg === undefined || cfg.mode === "disabled") {
    return { enabled: true };
  }

  const requestId = randomBase64Url(16);
  const nowSec = execOptions.nowSeconds?.() ?? Math.floor(Date.now() / 1000);

  if (cfg.mode === "adapter") {
    const timeoutMs = cfg.timeoutMs ?? 3000;
    let rawResult: unknown;
    try {
      rawResult = await Promise.race([
        cfg.validator.validate({
          event,
          appId: appConfig.appId,
          identity,
          requestId,
        }),
        new Promise<never>((_resolve, reject) => {
          const timer = setTimeout(() => reject(new Error("Validation adapter timed out")), timeoutMs);
          timer.unref();
        }),
      ]);
    } catch (cause) {
      execOptions.auditLogger?.log({
        severity: "error",
        event: "user_validation_adapter_error",
        appId: appConfig.appId,
        provider: identity.provider,
        subject: identity.canonicalSubject,
        requestId,
        timestamp: nowSec,
      });
      throw new EasyAuthError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation service is temporarily unavailable.",
        oauthError: "validation_unavailable",
        cause,
      });
    }

    const parsed = validationWebhookResponseSchema.safeParse(rawResult);
    if (!parsed.success) {
      throw new EasyAuthError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation returned an invalid response.",
        oauthError: "validation_unavailable",
        cause: parsed.error,
      });
    }
    if (!parsed.data.enabled) {
      throw new EasyAuthError({
        code: "USER_DISABLED",
        httpStatus: 403,
        publicMessage: "User account is disabled for this application.",
        oauthError: "user_disabled",
      });
    }
    return {
      enabled: true,
      appUserId: parsed.data.appUserId,
      reason: parsed.data.reason,
      claims: sanitizeAppClaims(parsed.data.claims),
    };
  }

  // Webhook mode (SEC-016, SEC-017, SEC-018)
  const blockPrivateIps = cfg.blockPrivateIps ?? true;
  const allowInsecureLocalHttp = cfg.allowInsecureLocalHttp ?? false;
  const defaultDnsLookup: DnsLookupFn = (host) => lookup(host, { all: true });
  const skipDnsLookup = execOptions.fetchImpl !== undefined && execOptions.dnsLookup === undefined;

  const targetUrl = await assertSafeWebhookTarget(cfg.url, {
    blockPrivateIps,
    allowInsecureLocalHttp,
    skipDnsLookup,
    dnsLookup: execOptions.dnsLookup ?? defaultDnsLookup,
  });

  const payload: ValidationWebhookRequest = {
    event,
    appId: appConfig.appId,
    requestId,
    timestamp: nowSec,
    identity: {
      canonicalSubject: identity.canonicalSubject,
      provider: identity.provider,
      providerSub: identity.providerSub,
      email: identity.email,
      emailVerified: identity.emailVerified,
      name: identity.name,
      tenantId: identity.tenantId,
      hostedDomain: identity.hostedDomain,
    },
  };

  const rawBody = JSON.stringify(payload);
  const signature = signWebhookPayload(cfg.secret, nowSec, rawBody);
  const timeoutMs = cfg.timeoutMs ?? 3000;
  const maxRetries = cfg.maxRetries ?? 0;
  const fetchFn: FetchLike = execOptions.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));

  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      break;
    }

    let response: Response;
    try {
      response = await fetchFn(targetUrl.href, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-easyauth-timestamp": String(nowSec),
          "x-easyauth-request-id": requestId,
          "x-easyauth-signature": signature,
        },
        body: rawBody,
        redirect: "error",
        signal: AbortSignal.timeout(remainingMs),
      });
    } catch (cause) {
      lastError = cause;
      continue;
    }

    // Never retry on HTTP responses (4xx/5xx/3xx)
    if (!response.ok) {
      execOptions.auditLogger?.log({
        severity: "error",
        event: "user_validation_webhook_http_error",
        appId: appConfig.appId,
        provider: identity.provider,
        subject: identity.canonicalSubject,
        requestId,
        detail: `status=${response.status}`,
        timestamp: nowSec,
      });
      throw new EasyAuthError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation service returned an error.",
        oauthError: "validation_unavailable",
      });
    }

    let jsonBody: unknown;
    try {
      jsonBody = await response.json();
    } catch (cause) {
      throw new EasyAuthError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation response was not valid JSON.",
        oauthError: "validation_unavailable",
        cause,
      });
    }

    const parsed = validationWebhookResponseSchema.safeParse(jsonBody);
    if (!parsed.success) {
      throw new EasyAuthError({
        code: "VALIDATION_UNAVAILABLE",
        httpStatus: 503,
        publicMessage: "User validation response failed schema validation.",
        oauthError: "validation_unavailable",
        cause: parsed.error,
      });
    }

    if (!parsed.data.enabled) {
      execOptions.auditLogger?.log({
        severity: "info",
        event: "user_validation_denied",
        appId: appConfig.appId,
        provider: identity.provider,
        subject: identity.canonicalSubject,
        requestId,
        timestamp: nowSec,
      });
      throw new EasyAuthError({
        code: "USER_DISABLED",
        httpStatus: 403,
        publicMessage: "User account is disabled for this application.",
        oauthError: "user_disabled",
      });
    }

    return {
      enabled: true,
      appUserId: parsed.data.appUserId,
      reason: parsed.data.reason,
      claims: sanitizeAppClaims(parsed.data.claims),
    };
  }

  if (isEasyAuthError(lastError)) {
    throw lastError;
  }

  execOptions.auditLogger?.log({
    severity: "error",
    event: "user_validation_webhook_network_error",
    appId: appConfig.appId,
    provider: identity.provider,
    subject: identity.canonicalSubject,
    requestId,
    timestamp: nowSec,
  });

  throw new EasyAuthError({
    code: "VALIDATION_UNAVAILABLE",
    httpStatus: 503,
    publicMessage: "User validation service is temporarily unavailable.",
    oauthError: "validation_unavailable",
    cause: lastError,
  });
}
