import { DatabaseSync } from "node:sqlite";
import {
  constantTimeEqual,
  type AuthCodeRecord,
  type OidcTransaction,
  type PrimitiveClaimValue,
  type RefreshFamily,
  type RefreshRevocationReason,
  type StoreAdapter,
} from "@easy-auth/core";

export interface SqliteStoreOptions {
  /** File path or `":memory:"` for in-process SQLite storage */
  readonly path: string;
  readonly nowSeconds?: (() => number) | undefined;
}

/**
 * Production single-node `StoreAdapter` backed by Node's built-in `node:sqlite` (`DatabaseSync`).
 * Enables WAL mode and executes atomic `BEGIN IMMEDIATE` transactions for single-use code
 * consumption and CAS refresh-token rotation with reuse detection (SEC-012, SEC-013).
 */
export class SqliteStoreAdapter implements StoreAdapter {
  private readonly db: DatabaseSync;
  private readonly nowSeconds: () => number;

  public constructor(options: SqliteStoreOptions) {
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.db = new DatabaseSync(options.path, { timeout: 5000 });
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS oidc_transactions (
        tx_hash TEXT PRIMARY KEY,
        state TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_oidc_tx_expires ON oidc_transactions(expires_at);

      CREATE TABLE IF NOT EXISTS auth_codes (
        code_hash TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON auth_codes(expires_at);

      CREATE TABLE IF NOT EXISTS refresh_families (
        family_id TEXT PRIMARY KEY,
        app_id TEXT NOT NULL,
        subject TEXT NOT NULL,
        current_token_hash TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        absolute_expires_at INTEGER NOT NULL,
        revoked_at INTEGER,
        revoked_reason TEXT
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_families_app_sub ON refresh_families(app_id, subject);
      CREATE INDEX IF NOT EXISTS idx_families_abs_exp ON refresh_families(absolute_expires_at);

      CREATE TABLE IF NOT EXISTS refresh_token_hashes (
        token_hash TEXT PRIMARY KEY,
        family_id TEXT NOT NULL REFERENCES refresh_families(family_id) ON DELETE CASCADE,
        absolute_expires_at INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_token_hashes_family ON refresh_token_hashes(family_id);
    `);
  }

  public close(): void {
    this.db.close();
  }

  public async saveOidcTransaction(tx: OidcTransaction): Promise<void> {
    this.pruneExpired();
    this.db
      .prepare(
        `INSERT OR REPLACE INTO oidc_transactions (tx_hash, state, payload_json, expires_at) VALUES (?, ?, ?, ?)`,
      )
      .run(tx.txHash, tx.state, JSON.stringify(tx), tx.expiresAt);
  }

  public async consumeOidcTransaction(txHash: string, state: string): Promise<OidcTransaction | null> {
    return this.inImmediateTransaction(() => {
      const row = this.db
        .prepare(`SELECT state, payload_json, expires_at FROM oidc_transactions WHERE tx_hash = ?`)
        .get(txHash) as { state: string; payload_json: string; expires_at: number } | undefined;

      if (row === undefined) {
        return null;
      }
      // Single-use delete on any attempt
      this.db.prepare(`DELETE FROM oidc_transactions WHERE tx_hash = ?`).run(txHash);

      if (row.expires_at <= this.nowSeconds() || !constantTimeEqual(row.state, state)) {
        return null;
      }
      return JSON.parse(row.payload_json) as OidcTransaction;
    });
  }

  public async saveAuthCode(record: AuthCodeRecord): Promise<void> {
    this.pruneExpired();
    this.db
      .prepare(`INSERT OR REPLACE INTO auth_codes (code_hash, payload_json, expires_at) VALUES (?, ?, ?)`)
      .run(record.codeHash, JSON.stringify(record), record.expiresAt);
  }

  public async consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    return this.inImmediateTransaction(() => {
      const row = this.db
        .prepare(`SELECT payload_json, expires_at FROM auth_codes WHERE code_hash = ?`)
        .get(codeHash) as { payload_json: string; expires_at: number } | undefined;

      if (row === undefined) {
        return null;
      }
      this.db.prepare(`DELETE FROM auth_codes WHERE code_hash = ?`).run(codeHash);

      if (row.expires_at <= this.nowSeconds()) {
        return null;
      }
      return JSON.parse(row.payload_json) as AuthCodeRecord;
    });
  }

  public async createRefreshFamily(family: RefreshFamily): Promise<void> {
    this.pruneExpired();
    this.inImmediateTransaction(() => {
      this.db
        .prepare(
          `INSERT INTO refresh_families (
            family_id, app_id, subject, current_token_hash, payload_json,
            expires_at, absolute_expires_at, revoked_at, revoked_reason
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          family.familyId,
          family.appId,
          family.subject,
          family.currentTokenHash,
          JSON.stringify(family),
          family.expiresAt,
          family.absoluteExpiresAt,
          family.revokedAt ?? null,
          family.revokedReason ?? null,
        );
      this.db
        .prepare(
          `INSERT INTO refresh_token_hashes (token_hash, family_id, absolute_expires_at) VALUES (?, ?, ?)`,
        )
        .run(family.currentTokenHash, family.familyId, family.absoluteExpiresAt);
    });
  }

  public async findFamilyByTokenHash(
    tokenHash: string,
  ): Promise<{ readonly family: RefreshFamily; readonly isCurrent: boolean } | null> {
    const row = this.db
      .prepare(
        `SELECT f.payload_json, f.current_token_hash
         FROM refresh_token_hashes h
         JOIN refresh_families f ON f.family_id = h.family_id
         WHERE h.token_hash = ?`,
      )
      .get(tokenHash) as { payload_json: string; current_token_hash: string } | undefined;

    if (row === undefined) {
      return null;
    }
    const family = JSON.parse(row.payload_json) as RefreshFamily;
    return {
      family,
      isCurrent: constantTimeEqual(row.current_token_hash, tokenHash),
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
    return this.inImmediateTransaction(() => {
      const row = this.db
        .prepare(`SELECT payload_json, current_token_hash, revoked_at FROM refresh_families WHERE family_id = ?`)
        .get(params.familyId) as
        | { payload_json: string; current_token_hash: string; revoked_at: number | null }
        | undefined;

      if (row === undefined) {
        return "not_found";
      }
      if (row.revoked_at !== null) {
        return "revoked";
      }

      const family = JSON.parse(row.payload_json) as RefreshFamily;
      if (!constantTimeEqual(row.current_token_hash, params.expectedCurrentHash)) {
        const revokedFamily: RefreshFamily = {
          ...family,
          revokedAt: params.rotatedAt,
          revokedReason: "reuse_detected",
        };
        this.db
          .prepare(
            `UPDATE refresh_families SET revoked_at = ?, revoked_reason = ?, payload_json = ? WHERE family_id = ?`,
          )
          .run(params.rotatedAt, "reuse_detected", JSON.stringify(revokedFamily), params.familyId);
        return "reuse_detected";
      }

      const clampedExpiresAt = Math.min(params.newExpiresAt, family.absoluteExpiresAt);
      const updatedFamily: RefreshFamily = {
        ...family,
        currentTokenHash: params.newTokenHash,
        generation: family.generation + 1,
        expiresAt: clampedExpiresAt,
        appUserId: params.appUserId !== undefined ? params.appUserId : family.appUserId,
        appClaims: params.appClaims !== undefined ? params.appClaims : family.appClaims,
      };

      this.db
        .prepare(
          `UPDATE refresh_families
           SET current_token_hash = ?, expires_at = ?, payload_json = ?
           WHERE family_id = ?`,
        )
        .run(params.newTokenHash, clampedExpiresAt, JSON.stringify(updatedFamily), params.familyId);

      this.db
        .prepare(
          `INSERT INTO refresh_token_hashes (token_hash, family_id, absolute_expires_at) VALUES (?, ?, ?)`,
        )
        .run(params.newTokenHash, params.familyId, family.absoluteExpiresAt);

      return "rotated";
    });
  }

  public async revokeFamily(familyId: string, reason: RefreshRevocationReason): Promise<void> {
    const now = this.nowSeconds();
    this.inImmediateTransaction(() => {
      const row = this.db
        .prepare(`SELECT payload_json, revoked_at FROM refresh_families WHERE family_id = ?`)
        .get(familyId) as { payload_json: string; revoked_at: number | null } | undefined;
      if (row === undefined || row.revoked_at !== null) {
        return;
      }
      const family = JSON.parse(row.payload_json) as RefreshFamily;
      const updated: RefreshFamily = {
        ...family,
        revokedAt: now,
        revokedReason: reason,
      };
      this.db
        .prepare(
          `UPDATE refresh_families SET revoked_at = ?, revoked_reason = ?, payload_json = ? WHERE family_id = ?`,
        )
        .run(now, reason, JSON.stringify(updated), familyId);
    });
  }

  public async revokeAllUserFamilies(appId: string, subject: string): Promise<number> {
    const now = this.nowSeconds();
    return this.inImmediateTransaction(() => {
      const rows = this.db
        .prepare(
          `SELECT family_id, payload_json FROM refresh_families
           WHERE app_id = ? AND subject = ? AND revoked_at IS NULL`,
        )
        .all(appId, subject) as { family_id: string; payload_json: string }[];

      const updateStmt = this.db.prepare(
        `UPDATE refresh_families SET revoked_at = ?, revoked_reason = ?, payload_json = ? WHERE family_id = ?`,
      );

      for (const row of rows) {
        const family = JSON.parse(row.payload_json) as RefreshFamily;
        const updated: RefreshFamily = {
          ...family,
          revokedAt: now,
          revokedReason: "logout_all",
        };
        updateStmt.run(now, "logout_all", JSON.stringify(updated), row.family_id);
      }
      return rows.length;
    });
  }

  private inImmediateTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  private pruneExpired(): void {
    const now = this.nowSeconds();
    this.db.prepare(`DELETE FROM oidc_transactions WHERE expires_at <= ?`).run(now);
    this.db.prepare(`DELETE FROM auth_codes WHERE expires_at <= ?`).run(now);
    this.db.prepare(`DELETE FROM refresh_families WHERE absolute_expires_at <= ?`).run(now);
  }
}
