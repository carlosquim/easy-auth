/**
 * Fixed public error codes emitted by `@easy-auth/core`.
 * Never leak raw secrets, stack traces, or internal policy details in public messages (SEC-022).
 */
export type EasyAuthErrorCode =
  | "INVALID_CONFIG"
  | "APP_NOT_FOUND"
  | "PROVIDER_NOT_ENABLED"
  | "INVALID_REDIRECT_URI"
  | "INVALID_PKCE"
  | "INVALID_TRANSACTION"
  | "INVALID_GRANT"
  | "ACCESS_DENIED"
  | "PROVIDER_ERROR"
  | "USER_DISABLED"
  | "VALIDATION_UNAVAILABLE"
  | "INVALID_TOKEN"
  | "INVALID_REFRESH_TOKEN"
  | "SESSION_REVOKED"
  | "SESSION_EXPIRED"
  | "TOKEN_REUSE_DETECTED"
  | "CONCURRENT_REFRESH"
  | "CSRF_REJECTED"
  | "SSRF_BLOCKED"
  | "INTERNAL_ERROR";

export interface CallbackErrorContext {
  readonly appId: string;
  readonly appRedirectUri: string;
  readonly spaState?: string | undefined;
}

export interface EasyAuthErrorOptions {
  readonly code: EasyAuthErrorCode;
  readonly httpStatus: number;
  readonly publicMessage: string;
  /** Optional safe callback error parameter value (`?error=...`) per spec 01 §6 */
  readonly oauthError?: "access_denied" | "invalid_request" | "provider_error" | "user_disabled" | "validation_unavailable" | "server_error" | undefined;
  readonly callbackContext?: CallbackErrorContext | undefined;
  readonly cause?: unknown;
}

/**
 * Typed security & protocol error carrying a safe external message separate from diagnostic cause.
 */
export class EasyAuthError extends Error {
  public readonly code: EasyAuthErrorCode;
  public readonly httpStatus: number;
  public readonly publicMessage: string;
  public readonly oauthError?:
    | "access_denied"
    | "invalid_request"
    | "provider_error"
    | "user_disabled"
    | "validation_unavailable"
    | "server_error"
    | undefined;
  public readonly callbackContext?: CallbackErrorContext | undefined;

  public constructor(options: EasyAuthErrorOptions) {
    super(options.publicMessage, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "EasyAuthError";
    this.code = options.code;
    this.httpStatus = options.httpStatus;
    this.publicMessage = options.publicMessage;
    this.oauthError = options.oauthError;
    this.callbackContext = options.callbackContext;
  }

  /** Safe JSON representation containing zero internal causes or secrets (SEC-022). */
  public toPublicJSON(): { readonly error: EasyAuthErrorCode; readonly message: string } {
    return {
      error: this.code,
      message: this.publicMessage,
    };
  }
}

export function isEasyAuthError(value: unknown): value is EasyAuthError {
  return value instanceof EasyAuthError;
}
