import type { JWK } from "jose";
import { EasyAuthError, isEasyAuthError } from "./errors.js";
import { OidcClient, type CreateAuthUrlInput, type CreateAuthUrlResult, type HandleCallbackInput } from "./oidc.js";
import { TokenManager, type TokenSuccessResult } from "./tokens.js";
import type {
  AppConfig,
  AppConfigProvider,
  AuditLogger,
  FetchLike,
  OidcProvider,
  StoreAdapter,
} from "./types.js";
import { runUserValidation, type DnsLookupFn } from "./validation.js";

export interface EasyAuthEngineOptions {
  readonly appConfigProvider: AppConfigProvider;
  readonly store: StoreAdapter;
  readonly fetchImpl?: FetchLike | undefined;
  readonly dnsLookup?: DnsLookupFn | undefined;
  readonly auditLogger?: AuditLogger | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

export interface CallbackCompletionResult {
  readonly redirectUrl: string;
  readonly appId: string;
  readonly provider: OidcProvider;
  readonly subject: string;
}

/**
 * High-level facade coordinating `AppConfigProvider`, `StoreAdapter`, OIDC flows,
 * optional fail-closed backend validation, JWT minting, and refresh token rotation.
 */
export class EasyAuthEngine {
  private readonly appConfigProvider: AppConfigProvider;
  private readonly store: StoreAdapter;
  private readonly oidc: OidcClient;
  private readonly tokens: TokenManager;
  private readonly auditLogger?: AuditLogger | undefined;
  private readonly fetchImpl?: FetchLike | undefined;
  private readonly dnsLookup?: DnsLookupFn | undefined;
  private readonly nowSeconds: () => number;

  public constructor(options: EasyAuthEngineOptions) {
    this.appConfigProvider = options.appConfigProvider;
    this.store = options.store;
    this.auditLogger = options.auditLogger;
    this.fetchImpl = options.fetchImpl;
    this.dnsLookup = options.dnsLookup;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

    this.oidc = new OidcClient({
      fetchImpl: this.fetchImpl,
      auditLogger: this.auditLogger,
      nowSeconds: this.nowSeconds,
    });
    this.tokens = new TokenManager({
      fetchImpl: this.fetchImpl,
      dnsLookup: this.dnsLookup,
      auditLogger: this.auditLogger,
      nowSeconds: this.nowSeconds,
    });
  }

  public async getAppConfig(appId: string): Promise<AppConfig> {
    const cfg = await this.appConfigProvider.getAppConfig(appId);
    if (cfg === null) {
      throw new EasyAuthError({
        code: "APP_NOT_FOUND",
        httpStatus: 404,
        publicMessage: `Application "${appId}" is not configured.`,
      });
    }
    return cfg;
  }

  public async startLogin(appId: string, input: CreateAuthUrlInput): Promise<CreateAuthUrlResult> {
    const appConfig = await this.getAppConfig(appId);
    return this.oidc.createAuthorizationUrl(appConfig, this.store, input);
  }

  public async completeCallback(appId: string, input: HandleCallbackInput): Promise<CallbackCompletionResult> {
    const appConfig = await this.getAppConfig(appId);
    const { tx, identity } = await this.oidc.handleCallback(appConfig, this.store, input);

    let validationResult: Awaited<ReturnType<typeof runUserValidation>>;
    try {
      validationResult = await runUserValidation(appConfig, "login", identity, {
        fetchImpl: this.fetchImpl,
        dnsLookup: this.dnsLookup,
        auditLogger: this.auditLogger,
        nowSeconds: this.nowSeconds,
      });
    } catch (err) {
      if (isEasyAuthError(err)) {
        throw new EasyAuthError({
          code: err.code,
          httpStatus: err.httpStatus,
          publicMessage: err.publicMessage,
          oauthError: err.oauthError,
          callbackContext: {
            appId: appConfig.appId,
            appRedirectUri: tx.appRedirectUri,
            spaState: tx.spaState,
          },
          cause: err.cause,
        });
      }
      throw err;
    }

    const code = await this.tokens.issueAuthCode(appConfig, this.store, tx, identity, validationResult);

    const redirectUrl = new URL(tx.appRedirectUri);
    redirectUrl.searchParams.set("code", code);
    if (tx.spaState !== undefined) {
      redirectUrl.searchParams.set("state", tx.spaState);
    }

    return {
      redirectUrl: redirectUrl.href,
      appId: appConfig.appId,
      provider: identity.provider,
      subject: identity.canonicalSubject,
    };
  }

  public async exchangeAuthCode(
    appId: string,
    params: {
      readonly code: string;
      readonly redirectUri: string;
      readonly codeVerifier?: string | undefined;
    },
  ): Promise<TokenSuccessResult> {
    const appConfig = await this.getAppConfig(appId);
    return this.tokens.exchangeAuthCode(appConfig, this.store, params);
  }

  public async refreshSession(appId: string, refreshToken: string): Promise<TokenSuccessResult> {
    const appConfig = await this.getAppConfig(appId);
    return this.tokens.refreshSession(appConfig, this.store, refreshToken);
  }

  public async logout(appId: string, refreshToken: string): Promise<void> {
    const appConfig = await this.getAppConfig(appId);
    await this.tokens.logout(appConfig, this.store, refreshToken);
  }

  public async logoutAll(appId: string, subject: string): Promise<number> {
    const appConfig = await this.getAppConfig(appId);
    return this.tokens.logoutAll(appConfig, this.store, subject);
  }

  public async getJwks(appId: string): Promise<{ readonly keys: readonly JWK[] }> {
    const appConfig = await this.getAppConfig(appId);
    return this.tokens.getJwks(appConfig);
  }
}
