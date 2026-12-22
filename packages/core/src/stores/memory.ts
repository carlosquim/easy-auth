import { constantTimeEqual } from "../crypto.js";
import type {
  AuthCodeRecord,
  OidcTransaction,
  PrimitiveClaimValue,
  RefreshFamily,
  RefreshRevocationReason,
  StoreAdapter,
} from "../types.js";

/**
 * In-memory `StoreAdapter` implementation for development and unit/security test suites.
 * Preserves historical rotated refresh token hashes up to `absoluteExpiresAt` to catch token reuse (SEC-013).
 */
export class MemoryStoreAdapter implements StoreAdapter {
  private readonly oidcTransactions = new Map<string, OidcTransaction>();
  private readonly authCodes = new Map<string, AuthCodeRecord>();
  private readonly families = new Map<string, RefreshFamily>();
  private readonly tokenHashToFamily = new Map<string, string>();
  private readonly nowSeconds: () => number;

  public constructor(nowSeconds: () => number = () => Math.floor(Date.now() / 1000)) {
    this.nowSeconds = nowSeconds;
  }

  public async saveOidcTransaction(tx: OidcTransaction): Promise<void> {
    this.pruneExpired();
    this.oidcTransactions.set(tx.txHash, tx);
  }

  public async consumeOidcTransaction(txHash: string, state: string): Promise<OidcTransaction | null> {
    const tx = this.oidcTransactions.get(txHash);
    if (tx === undefined) {
      return null;
    }
    // Single-use: remove immediately on any consumption attempt to block replay
    this.oidcTransactions.delete(txHash);
    if (tx.expiresAt <= this.nowSeconds()) {
      return null;
    }
    if (!constantTimeEqual(tx.state, state)) {
      return null;
    }
    return tx;
  }

  public async saveAuthCode(record: AuthCodeRecord): Promise<void> {
    this.pruneExpired();
    this.authCodes.set(record.codeHash, record);
  }

  public async consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const record = this.authCodes.get(codeHash);
    if (record === undefined) {
      return null;
    }
    this.authCodes.delete(codeHash);
    if (record.expiresAt <= this.nowSeconds()) {
      return null;
    }
    return record;
  }

  public async createRefreshFamily(family: RefreshFamily): Promise<void> {
    this.pruneExpired();
    this.families.set(family.familyId, family);
    this.tokenHashToFamily.set(family.currentTokenHash, family.familyId);
  }

  public async findFamilyByTokenHash(
    tokenHash: string,
  ): Promise<{ readonly family: RefreshFamily; readonly isCurrent: boolean } | null> {
    const familyId = this.tokenHashToFamily.get(tokenHash);
    if (familyId === undefined) {
      return null;
    }
    const family = this.families.get(familyId);
    if (family === undefined) {
      return null;
    }
    return {
      family,
      isCurrent: constantTimeEqual(family.currentTokenHash, tokenHash),
    };
  }

  public async rotateRefreshToken(params: {
    readonly familyId: string;
    readonly expectedCurrentHash: string;
    readonly newTokenHash: string;
    readonly newExpiresAt: number;
    readonly rotatedAt: number;
    readonly appUserId?: string | undefined;
    readonly appClaims?: Readonly<Record<string, PrimitiveClaimValue>> | undefined;
  }): Promise<"rotated" | "reuse_detected" | "revoked" | "not_found"> {
    const family = this.families.get(params.familyId);
    if (family === undefined) {
      return "not_found";
    }
    if (family.revokedAt !== undefined) {
      return "revoked";
    }
    if (!constantTimeEqual(family.currentTokenHash, params.expectedCurrentHash)) {
      await this.revokeFamily(family.familyId, "reuse_detected");
      return "reuse_detected";
    }

    const updated: RefreshFamily = {
      ...family,
      currentTokenHash: params.newTokenHash,
      generation: family.generation + 1,
      expiresAt: Math.min(params.newExpiresAt, family.absoluteExpiresAt),
      appUserId: params.appUserId !== undefined ? params.appUserId : family.appUserId,
      appClaims: params.appClaims !== undefined ? params.appClaims : family.appClaims,
    };
    this.families.set(family.familyId, updated);
    this.tokenHashToFamily.set(params.newTokenHash, family.familyId);
    return "rotated";
  }

  public async revokeFamily(familyId: string, reason: RefreshRevocationReason): Promise<void> {
    const family = this.families.get(familyId);
    if (family === undefined || family.revokedAt !== undefined) {
      return;
    }
    this.families.set(familyId, {
      ...family,
      revokedAt: this.nowSeconds(),
      revokedReason: reason,
    });
  }

  public async revokeAllUserFamilies(appId: string, subject: string): Promise<number> {
    let count = 0;
    const now = this.nowSeconds();
    for (const [familyId, family] of this.families.entries()) {
      if (family.appId === appId && family.subject === subject && family.revokedAt === undefined) {
        this.families.set(familyId, {
          ...family,
          revokedAt: now,
          revokedReason: "logout_all",
        });
        count += 1;
      }
    }
    return count;
  }

  /** Inspection helper for security tests verifying zero plaintext token persistence (SEC-012). */
  public snapshotForTests(): {
    readonly families: readonly RefreshFamily[];
    readonly tokenHashKeys: readonly string[];
  } {
    return {
      families: [...this.families.values()],
      tokenHashKeys: [...this.tokenHashToFamily.keys()],
    };
  }

  private pruneExpired(): void {
    const now = this.nowSeconds();
    for (const [key, tx] of this.oidcTransactions.entries()) {
      if (tx.expiresAt <= now) {
        this.oidcTransactions.delete(key);
      }
    }
    for (const [key, code] of this.authCodes.entries()) {
      if (code.expiresAt <= now) {
        this.authCodes.delete(key);
      }
    }
    for (const [familyId, family] of this.families.entries()) {
      if (family.absoluteExpiresAt <= now) {
        this.families.delete(familyId);
        for (const [hash, fId] of this.tokenHashToFamily.entries()) {
          if (fId === familyId) {
            this.tokenHashToFamily.delete(hash);
          }
        }
      }
    }
  }
}
