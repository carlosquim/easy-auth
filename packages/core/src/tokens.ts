import { randomUUID } from "node:crypto";
import { SignJWT, type JWK } from "jose";
import { sanitizeAppClaims } from "./config.js";
import {
  importSigningKey,
  randomBase64Url,
  sha256Hex,
  verifyPkceChallengeS256,
  type ImportedSigningKey,
} from "./crypto.js";
import { EasyAuthError } from "./errors.js";
import type {
  AccessTokenClaims,
  AppConfig,
  AuditLogger,
  AuthCodeRecord,
  OidcTransaction,
  PrimitiveClaimValue,
  PublicUserSummary,
  RefreshFamily,
  StoreAdapter,
  UserValidationResult,
  VerifiedIdentity,
} from "./types.js";
import { runUserValidation, type ValidationExecutionOptions } from "./validation.js";

const AUTH_CODE_TTL_SECONDS = 60;
const DEFAULT_ACCESS_TTL_SECONDS = 600;
const DEFAULT_REFRESH_IDLE_TTL_SECONDS = 604_800;
const DEFAULT_REFRESH_ABSOLUTE_TTL_SECONDS = 2_592_000;

export interface TokenSuccessResult {
  readonly accessToken: string;
  readonly tokenType: "Bearer";
  readonly expiresIn: number;
  readonly refreshToken: string;
  readonly familyId: string;
  readonly user: PublicUserSummary;
}

export interface TokenEngineOptions extends ValidationExecutionOptions {
  readonly auditLogger?: AuditLogger | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

function buildPublicUserSummary(identity: VerifiedIdentity, appUserId?: string): PublicUserSummary {
  return {
    subject: identity.canonicalSubject,
    provider: identity.provider,
    providerSub: identity.providerSub,
    appUserId,
    email: identity.email,
    name: identity.name,
  };
}

/**
 * Manages Access JWT minting (`EdDSA`/`RS256`), JWKS export, single-use `easy_code` handoff,
 * and SHA-256 refresh token rotation with strict family revocation on reuse (SEC-008..SEC-015).
 */
export class TokenManager {
  private readonly importedKeyCache = new Map<string, readonly ImportedSigningKey[]>();
  private readonly nowSeconds: () => number;
  private readonly auditLogger?: AuditLogger | undefined;
  private readonly validationOptions: ValidationExecutionOptions;

  public constructor(options: TokenEngineOptions = {}) {
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.auditLogger = options.auditLogger;
    this.validationOptions = options;
  }

  public async getJwks(appConfig: AppConfig): Promise<{ readonly keys: readonly JWK[] }> {
    const keys = await this.getImportedKeys(appConfig);
    return {
      keys: keys.map((k) => k.publicJwk),
    };
  }

  /** Issues a 60s single-use opaque handoff code for SPA redirect (SEC-008). */
  public async issueAuthCode(
    appConfig: AppConfig,
    store: StoreAdapter,
    tx: OidcTransaction,
    identity: VerifiedIdentity,
    validation: UserValidationResult,
  ): Promise<string> {
    const code = randomBase64Url(32);
    const now = this.nowSeconds();
    const record: AuthCodeRecord = {
      codeHash: sha256Hex(code),
      appId: appConfig.appId,
      appRedirectUri: tx.appRedirectUri,
      spaCodeChallenge: tx.spaCodeChallenge,
      identity,
      appUserId: validation.appUserId,
      appClaims: sanitizeAppClaims(validation.claims),
      expiresAt: now + AUTH_CODE_TTL_SECONDS,
    };
    await store.saveAuthCode(record);
    return code;
  }

  /** Exchanges a single-use `easy_code` + SPA PKCE verifier for Access JWT + Refresh Token (SEC-001, SEC-008). */
  public async exchangeAuthCode(
    appConfig: AppConfig,
    store: StoreAdapter,
    params: {
      readonly code: string;
      readonly redirectUri: string;
      readonly codeVerifier?: string | undefined;
    },
  ): Promise<TokenSuccessResult> {
    if (params.code.length === 0) {
      throw new EasyAuthError({
        code: "INVALID_GRANT",
        httpStatus: 400,
        publicMessage: "Invalid or expired authorization code.",
      });
    }

    const record = await store.consumeAuthCode(sha256Hex(params.code));
    if (record === null || record.appId !== appConfig.appId) {
      throw new EasyAuthError({
        code: "INVALID_GRANT",
        httpStatus: 400,
        publicMessage: "Invalid or expired authorization code.",
      });
    }

    if (record.appRedirectUri !== params.redirectUri) {
      throw new EasyAuthError({
        code: "INVALID_GRANT",
        httpStatus: 400,
        publicMessage: "redirect_uri did not match authorization request.",
      });
    }

    const requireSpaPkce = appConfig.tokens.requireSpaPkce ?? true;
    if (requireSpaPkce || record.spaCodeChallenge !== undefined) {
      if (
        record.spaCodeChallenge === undefined ||
        params.codeVerifier === undefined ||
        !verifyPkceChallengeS256(params.codeVerifier, record.spaCodeChallenge)
      ) {
        throw new EasyAuthError({
          code: "INVALID_PKCE",
          httpStatus: 400,
          publicMessage: "PKCE code_verifier verification failed.",
        });
      }
    }

    const now = this.nowSeconds();
    const idleTtl = appConfig.tokens.refreshIdleTtlSeconds ?? DEFAULT_REFRESH_IDLE_TTL_SECONDS;
    const absTtl = appConfig.tokens.refreshAbsoluteTtlSeconds ?? DEFAULT_REFRESH_ABSOLUTE_TTL_SECONDS;
    const refreshToken = randomBase64Url(32);
    const familyId = randomUUID();

    const family: RefreshFamily = {
      familyId,
      appId: appConfig.appId,
      subject: record.identity.canonicalSubject,
      provider: record.identity.provider,
      providerSub: record.identity.providerSub,
      identity: record.identity,
      appUserId: record.appUserId,
      appClaims: record.appClaims,
      currentTokenHash: sha256Hex(refreshToken),
      generation: 1,
      createdAt: now,
      expiresAt: now + idleTtl,
      absoluteExpiresAt: now + absTtl,
    };

    await store.createRefreshFamily(family);

    const { accessToken, expiresIn } = await this.mintAccessToken(
      appConfig,
      record.identity,
      record.appUserId,
      record.appClaims,
    );

    return {
      accessToken,
      tokenType: "Bearer",
      expiresIn,
      refreshToken,
      familyId,
      user: buildPublicUserSummary(record.identity, record.appUserId),
    };
  }

  /**
   * Rotates a refresh token with atomic CAS check and immediate family revocation on reuse (SEC-012..SEC-016).
   */
  public async refreshSession(
    appConfig: AppConfig,
    store: StoreAdapter,
    presentedRefreshToken: string,
  ): Promise<TokenSuccessResult> {
    if (presentedRefreshToken.length === 0) {
      throw new EasyAuthError({
        code: "INVALID_REFRESH_TOKEN",
        httpStatus: 401,
        publicMessage: "Missing refresh token.",
      });
    }

    const presentedHash = sha256Hex(presentedRefreshToken);
    const found = await store.findFamilyByTokenHash(presentedHash);
    if (found === null || found.family.appId !== appConfig.appId) {
      throw new EasyAuthError({
        code: "INVALID_REFRESH_TOKEN",
        httpStatus: 401,
        publicMessage: "Invalid refresh token.",
      });
    }

    const { family, isCurrent } = found;
    if (family.revokedAt !== undefined) {
      throw new EasyAuthError({
        code: "SESSION_REVOKED",
        httpStatus: 401,
        publicMessage: "Session has been revoked.",
      });
    }

    const now = this.nowSeconds();
    if (now >= family.expiresAt || now >= family.absoluteExpiresAt) {
      await store.revokeFamily(family.familyId, "expired");
      throw new EasyAuthError({
        code: "SESSION_EXPIRED",
        httpStatus: 401,
        publicMessage: "Session has expired.",
      });
    }

    // SEC-013: Historical token hash replayed -> revoke entire family immediately
    if (!isCurrent) {
      await store.revokeFamily(family.familyId, "reuse_detected");
      this.auditLogger?.log({
        severity: "error",
        event: "refresh_reuse_detected",
        appId: appConfig.appId,
        provider: family.provider,
        subject: family.subject,
        familyId: family.familyId,
        timestamp: now,
      });
      throw new EasyAuthError({
        code: "TOKEN_REUSE_DETECTED",
        httpStatus: 401,
        publicMessage: "Refresh token reuse detected; session family revoked.",
      });
    }

    // SEC-016: Optional fail-closed backend validation before rotating
    let appUserId = family.appUserId;
    let appClaims = family.appClaims;
    if (appConfig.validation !== undefined && appConfig.validation.mode !== "disabled") {
      try {
        const validation = await runUserValidation(appConfig, "refresh", family.identity, {
          ...this.validationOptions,
          nowSeconds: this.nowSeconds,
          auditLogger: this.auditLogger,
        });
        if (validation.appUserId !== undefined) {
          appUserId = validation.appUserId;
        }
        if (validation.claims !== undefined) {
          appClaims = sanitizeAppClaims(validation.claims);
        }
      } catch (err) {
        if (err instanceof EasyAuthError && err.code === "USER_DISABLED") {
          await store.revokeFamily(family.familyId, "user_disabled");
        }
        throw err;
      }
    }

    const idleTtl = appConfig.tokens.refreshIdleTtlSeconds ?? DEFAULT_REFRESH_IDLE_TTL_SECONDS;
    const newRefreshToken = randomBase64Url(32);
    const newTokenHash = sha256Hex(newRefreshToken);
    const newExpiresAt = Math.min(now + idleTtl, family.absoluteExpiresAt);

    const rotationStatus = await store.rotateRefreshToken({
      familyId: family.familyId,
      expectedCurrentHash: presentedHash,
      newTokenHash,
      newExpiresAt,
      rotatedAt: now,
      appUserId,
      appClaims,
    });

    if (rotationStatus === "reuse_detected") {
      this.auditLogger?.log({
        severity: "error",
        event: "refresh_reuse_detected",
        appId: appConfig.appId,
        provider: family.provider,
        subject: family.subject,
        familyId: family.familyId,
        timestamp: now,
      });
      throw new EasyAuthError({
        code: "TOKEN_REUSE_DETECTED",
        httpStatus: 401,
        publicMessage: "Refresh token reuse detected; session family revoked.",
      });
    }

    if (rotationStatus === "revoked") {
      throw new EasyAuthError({
        code: "SESSION_REVOKED",
        httpStatus: 401,
        publicMessage: "Session has been revoked.",
      });
    }

    if (rotationStatus === "not_found") {
      throw new EasyAuthError({
        code: "INVALID_REFRESH_TOKEN",
        httpStatus: 401,
        publicMessage: "Invalid refresh token.",
      });
    }

    const { accessToken, expiresIn } = await this.mintAccessToken(appConfig, family.identity, appUserId, appClaims);
    return {
      accessToken,
      tokenType: "Bearer",
      expiresIn,
      refreshToken: newRefreshToken,
      familyId: family.familyId,
      user: buildPublicUserSummary(family.identity, appUserId),
    };
  }

  public async logout(appConfig: AppConfig, store: StoreAdapter, refreshToken: string): Promise<void> {
    if (refreshToken.length === 0) {
      return;
    }
    const found = await store.findFamilyByTokenHash(sha256Hex(refreshToken));
    if (found !== null && found.family.appId === appConfig.appId) {
      await store.revokeFamily(found.family.familyId, "logout");
    }
  }

  public async logoutAll(appConfig: AppConfig, store: StoreAdapter, subject: string): Promise<number> {
    return store.revokeAllUserFamilies(appConfig.appId, subject);
  }

  /** Mints a short-lived asymmetric Access JWT (`EdDSA` or `RS256`, SEC-009, SEC-010). */
  public async mintAccessToken(
    appConfig: AppConfig,
    identity: VerifiedIdentity,
    appUserId?: string,
    appClaims?: Readonly<Record<string, PrimitiveClaimValue>>,
  ): Promise<{ readonly accessToken: string; readonly expiresIn: number }> {
    const keys = await this.getImportedKeys(appConfig);
    const activeKey = keys.find((k) => k.active && k.privateKey !== undefined);
    if (activeKey === undefined || activeKey.privateKey === undefined) {
      throw new EasyAuthError({
        code: "INVALID_CONFIG",
        httpStatus: 500,
        publicMessage: "No active signing key available.",
      });
    }

    const now = this.nowSeconds();
    const expiresIn = appConfig.tokens.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TTL_SECONDS;
    const safeClaims = sanitizeAppClaims(appClaims);

    // Explicitly construct reserved claims after app_claims isolation (SEC-010)
    const payload: Record<string, unknown> = {
      provider: identity.provider,
      provider_sub: identity.providerSub,
    };
    if (appUserId !== undefined) {
      payload["app_user_id"] = appUserId;
    }
    if (identity.email !== undefined) {
      payload["email"] = identity.email;
    }
    if (identity.name !== undefined) {
      payload["name"] = identity.name;
    }
    if (safeClaims !== undefined && Object.keys(safeClaims).length > 0) {
      payload["app_claims"] = safeClaims;
    }

    // Set reserved claims via SignJWT dedicated builders so they cannot be shadowed
    const accessToken = await new SignJWT(payload)
      .setProtectedHeader({
        alg: activeKey.alg,
        typ: "at+jwt",
        kid: activeKey.kid,
      })
      .setIssuer(appConfig.issuer)
      .setSubject(identity.canonicalSubject)
      .setAudience(appConfig.appId)
      .setIssuedAt(now)
      .setNotBefore(now)
      .setExpirationTime(now + expiresIn)
      .setJti(randomUUID())
      .sign(activeKey.privateKey);

    return { accessToken, expiresIn };
  }

  private async getImportedKeys(appConfig: AppConfig): Promise<readonly ImportedSigningKey[]> {
    const cacheKey = `${appConfig.appId}:${appConfig.tokens.signingKeys.map((k) => `${k.kid}:${k.active}`).join(",")}`;
    const cached = this.importedKeyCache.get(cacheKey);
    if (cached !== undefined) {
      return cached;
    }
    const imported = await Promise.all(appConfig.tokens.signingKeys.map((k) => importSigningKey(k)));
    this.importedKeyCache.set(cacheKey, imported);
    return imported;
  }
}

export type { AccessTokenClaims };
