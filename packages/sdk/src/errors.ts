export type EasyAuthSdkErrorCode =
  | "INVALID_CONFIG"
  | "MISSING_TOKEN"
  | "INVALID_TOKEN"
  | "USER_DISABLED"
  | "VALIDATION_UNAVAILABLE"
  | "INVALID_WEBHOOK_SIGNATURE"
  | "PKCE_ERROR"
  | "CSRF_STATE_MISMATCH"
  | "AUTH_REQUEST_FAILED";

export interface EasyAuthSdkErrorOptions {
  readonly code: EasyAuthSdkErrorCode;
  readonly httpStatus: number;
  readonly publicMessage: string;
  readonly cause?: unknown;
}

/**
 * Typed SDK error separating safe public HTTP responses from internal causes (SEC-022).
 */
export class EasyAuthSdkError extends Error {
  public readonly code: EasyAuthSdkErrorCode;
  public readonly httpStatus: number;
  public readonly publicMessage: string;

  public constructor(options: EasyAuthSdkErrorOptions) {
    super(options.publicMessage, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "EasyAuthSdkError";
    this.code = options.code;
    this.httpStatus = options.httpStatus;
    this.publicMessage = options.publicMessage;
  }

  public toPublicJSON(): { readonly error: EasyAuthSdkErrorCode; readonly message: string } {
    return {
      error: this.code,
      message: this.publicMessage,
    };
  }
}

export function isEasyAuthSdkError(value: unknown): value is EasyAuthSdkError {
  return value instanceof EasyAuthSdkError;
}
