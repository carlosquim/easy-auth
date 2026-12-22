import { createHmac, timingSafeEqual } from "node:crypto";
import { EasyAuthSdkError } from "./errors.js";
import type { HeaderBag, ValidationWebhookRequest, WebhookVerificationOptions } from "./types.js";

const SIGNATURE_RE = /^v1=([0-9a-f]{64})$/;
const DEFAULT_MAX_SKEW_SECONDS = 300;

function readHeader(headers: HeaderBag, targetName: string): string | undefined {
  if (typeof (headers as Headers).get === "function") {
    const val = (headers as Headers).get(targetName);
    return val ?? undefined;
  }
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers as Record<string, string | readonly string[] | undefined>)) {
    if (k.toLowerCase() === lower) {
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

function hmacDigestBytes(secret: string, timestamp: number, rawBodyUtf8: string): Buffer {
  return createHmac("sha256", secret).update(`${timestamp}.${rawBodyUtf8}`, "utf8").digest();
}

function isValidWebhookPayload(value: unknown): value is ValidationWebhookRequest {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (obj["event"] !== "login" && obj["event"] !== "refresh") {
    return false;
  }
  if (typeof obj["appId"] !== "string" || typeof obj["requestId"] !== "string" || typeof obj["timestamp"] !== "number") {
    return false;
  }
  const id = obj["identity"];
  if (id === null || typeof id !== "object" || Array.isArray(id)) {
    return false;
  }
  const idObj = id as Record<string, unknown>;
  return (
    typeof idObj["canonicalSubject"] === "string" &&
    (idObj["provider"] === "google" || idObj["provider"] === "microsoft") &&
    typeof idObj["providerSub"] === "string" &&
    typeof idObj["emailVerified"] === "boolean"
  );
}

/**
 * Verifies an outbound `@easy-auth/service` validation webhook request (SEC-017):
 * - Enforces bounded timestamp skew (`<= 300s` default) against replay
 * - Constant-time HMAC-SHA256 verification over `${timestamp}.${rawBody}`
 * - Supports dual-secret rotation via `previousSecret`
 */
export function verifyValidationWebhook(options: WebhookVerificationOptions): ValidationWebhookRequest {
  if (options.secret.length === 0) {
    throw new EasyAuthSdkError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "Webhook secret is required.",
    });
  }

  const tsHeader = readHeader(options.headers, "x-easyauth-timestamp");
  const sigHeader = readHeader(options.headers, "x-easyauth-signature");
  if (tsHeader === undefined || sigHeader === undefined) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 401,
      publicMessage: "Missing webhook authentication headers.",
    });
  }

  if (!/^\d+$/.test(tsHeader.trim())) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 401,
      publicMessage: "Invalid webhook timestamp header.",
    });
  }

  const timestamp = Number.parseInt(tsHeader.trim(), 10);
  const nowSeconds = options.nowSeconds?.() ?? Math.floor(Date.now() / 1000);
  const maxSkew = options.maxSkewSeconds ?? DEFAULT_MAX_SKEW_SECONDS;
  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSeconds - timestamp) > maxSkew) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 401,
      publicMessage: "Webhook timestamp outside allowed replay window.",
    });
  }

  const sigMatch = SIGNATURE_RE.exec(sigHeader.trim());
  if (sigMatch === null) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 401,
      publicMessage: "Malformed webhook signature format.",
    });
  }

  const presentedDigest = Buffer.from(sigMatch[1]!, "hex");
  const rawBodyUtf8 =
    typeof options.rawBody === "string" ? options.rawBody : Buffer.from(options.rawBody).toString("utf8");

  const primaryDigest = hmacDigestBytes(options.secret, timestamp, rawBodyUtf8);
  let matched = timingSafeEqual(presentedDigest, primaryDigest);

  if (!matched && options.previousSecret !== undefined && options.previousSecret.length > 0) {
    const previousDigest = hmacDigestBytes(options.previousSecret, timestamp, rawBodyUtf8);
    matched = timingSafeEqual(presentedDigest, previousDigest);
  }

  if (!matched) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 401,
      publicMessage: "Webhook signature verification failed.",
    });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBodyUtf8);
  } catch (cause) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 400,
      publicMessage: "Webhook body was not valid JSON.",
      cause,
    });
  }

  if (!isValidWebhookPayload(parsed)) {
    throw new EasyAuthSdkError({
      code: "INVALID_WEBHOOK_SIGNATURE",
      httpStatus: 400,
      publicMessage: "Webhook payload failed schema validation.",
    });
  }

  return parsed;
}

/** Non-throwing wrapper around `verifyValidationWebhook`. */
export function safeVerifyValidationWebhook(
  options: WebhookVerificationOptions,
): { readonly valid: true; readonly payload: ValidationWebhookRequest } | { readonly valid: false; readonly error: EasyAuthSdkError } {
  try {
    const payload = verifyValidationWebhook(options);
    return { valid: true, payload };
  } catch (err) {
    if (err instanceof EasyAuthSdkError) {
      return { valid: false, error: err };
    }
    return {
      valid: false,
      error: new EasyAuthSdkError({
        code: "INVALID_WEBHOOK_SIGNATURE",
        httpStatus: 401,
        publicMessage: "Webhook verification failed.",
        cause: err,
      }),
    };
  }
}
