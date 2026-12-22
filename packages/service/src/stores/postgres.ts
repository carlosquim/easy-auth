import {
  constantTimeEqual,
  type AuthCodeRecord,
  type OidcTransaction,
  type PrimitiveClaimValue,
  type RefreshFamily,
  type RefreshRevocationReason,
  type StoreAdapter,
} from "@easy-auth/core";

export interface PostgresQueryResult<TRow = Record<string, unknown>> {
  readonly rows: readonly TRow[];
  readonly rowCount?: number | null | undefined;
}

export interface PostgresClientLike {
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PostgresQueryResult<TRow>>;
  release(): void;
}

/** Minimal driver-agnostic Postgres pool interface directly compatible with `pg.Pool`. */
export interface PostgresPoolLike {
  query<TRow = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[],
  ): Promise<PostgresQueryResult<TRow>>;
  connect(): Promise<PostgresClientLike>;
}

/** SQL DDL for PostgreSQL storage tables. */
export const POSTGRES_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS easy_auth_oidc_transactions (
  tx_hash TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_easy_auth_tx_exp ON easy_auth_oidc_transactions (expires_at);

CREATE TABLE IF NOT EXISTS easy_auth_auth_codes (
  code_hash TEXT PRIMARY KEY,
  payload_json JSONB NOT NULL,
  expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_easy_auth_codes_exp ON easy_auth_auth_codes (expires_at);

CREATE TABLE IF NOT EXISTS easy_auth_refresh_families (
  family_id TEXT PRIMARY KEY,
  app_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  current_token_hash TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  expires_at BIGINT NOT NULL,
  absolute_expires_at BIGINT NOT NULL,
  revoked_at BIGINT,
  revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_easy_auth_fam_app_sub ON easy_auth_refresh_families (app_id, subject);

CREATE TABLE IF NOT EXISTS easy_auth_refresh_token_hashes (
  token_hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL REFERENCES easy_auth_refresh_families(family_id) ON DELETE CASCADE,
  absolute_expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_easy_auth_rth_fam ON easy_auth_refresh_token_hashes (family_id);
`;

export interface PostgresStoreOptions {
  readonly pool: PostgresPoolLike;
  readonly nowSeconds?: (() => number) | undefined;
}

function parsePayload<T>(raw: unknown): T {
  return (typeof raw === "string" ? JSON.parse(raw) : raw) as T;
}

/**
 * Production PostgreSQL `StoreAdapter` using `DELETE ... RETURNING` for single-use
 * codes/transactions and `BEGIN` + `SET LOCAL statement_timeout = '3000ms'` + `SELECT ... FOR UPDATE`
 * row-level locks for atomic CAS refresh rotation with reuse detection (SEC-012, SEC-013).
 */
export class PostgresStoreAdapter implements StoreAdapter {
  private readonly pool: PostgresPoolLike;
  private readonly nowSeconds: () => number;

  public constructor(options: PostgresStoreOptions) {
    this.pool = options.pool;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  public async ensureSchema(): Promise<void> {
    await this.pool.query(POSTGRES_SCHEMA_SQL);
  }

  public async saveOidcTransaction(tx: OidcTransaction): Promise<void> {
    await this.pool.query(
      `INSERT INTO easy_auth_oidc_transactions (tx_hash, state, payload_json, expires_at)
       VALUES ($1, $2, $3::jsonb, $4)
       ON CONFLICT (tx_hash) DO UPDATE SET state = EXCLUDED.state, payload_json = EXCLUDED.payload_json, expires_at = EXCLUDED.expires_at`,
      [tx.txHash, tx.state, JSON.stringify(tx), tx.expiresAt],
    );
  }

  public async consumeOidcTransaction(txHash: string, state: string): Promise<OidcTransaction | null> {
    const res = await this.pool.query<{ state: string; payload_json: unknown; expires_at: string | number }>(
      `DELETE FROM easy_auth_oidc_transactions WHERE tx_hash = $1 RETURNING state, payload_json, expires_at`,
      [txHash],
    );
    const row = res.rows[0];
    if (row === undefined) {
      return null;
    }
    if (Number(row.expires_at) <= this.nowSeconds() || !constantTimeEqual(row.state, state)) {
      return null;
    }
    return parsePayload<OidcTransaction>(row.payload_json);
  }

  public async saveAuthCode(record: AuthCodeRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO easy_auth_auth_codes (code_hash, payload_json, expires_at)
       VALUES ($1, $2::jsonb, $3)
       ON CONFLICT (code_hash) DO UPDATE SET payload_json = EXCLUDED.payload_json, expires_at = EXCLUDED.expires_at`,
      [record.codeHash, JSON.stringify(record), record.expiresAt],
    );
  }

  public async consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const res = await this.pool.query<{ payload_json: unknown; expires_at: string | number }>(
      `DELETE FROM easy_auth_auth_codes WHERE code_hash = $1 RETURNING payload_json, expires_at`,
      [codeHash],
    );
    const row = res.rows[0];
    if (row === undefined) {
      return null;
    }
    if (Number(row.expires_at) <= this.nowSeconds()) {
      return null;
    }
    return parsePayload<AuthCodeRecord>(row.payload_json);
  }

  public async createRefreshFamily(family: RefreshFamily): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SET LOCAL statement_timeout = '3000ms'");
      await client.query(
        `INSERT INTO easy_auth_refresh_families (
          family_id, app_id, subject, current_token_hash, payload_json,
          expires_at, absolute_expires_at, revoked_at, revoked_reason
        ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9)`,
        [
          family.familyId,
          family.appId,
          family.subject,
          family.currentTokenHash,
          JSON.stringify(family),
          family.expiresAt,
          family.absoluteExpiresAt,
          family.revokedAt ?? null,
          family.revokedReason ?? null,
        ],
      );
      await client.query(
        `INSERT INTO easy_auth_refresh_token_hashes (token_hash, family_id, absolute_expires_at)
         VALUES ($1, $2, $3)`,
        [family.currentTokenHash, family.familyId, family.absoluteExpiresAt],
      );
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  public async findFamilyByTokenHash(
    tokenHash: string,
  ): Promise<{ readonly family: RefreshFamily; readonly isCurrent: boolean } | null> {
    const res = await this.pool.query<{ payload_json: unknown; current_token_hash: string }>(
      `SELECT f.payload_json, f.current_token_hash
       FROM easy_auth_refresh_token_hashes h
       JOIN easy_auth_refresh_families f ON f.family_id = h.family_id
       WHERE h.token_hash = $1`,
      [tokenHash],
    );
    const row = res.rows[0];
    if (row === undefined) {
      return null;
    }
    return {
      family: parsePayload<RefreshFamily>(row.payload_json),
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
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SET LOCAL statement_timeout = '3000ms'");
      const res = await client.query<{ payload_json: unknown; current_token_hash: string; revoked_at: string | number | null }>(
        `SELECT payload_json, current_token_hash, revoked_at
         FROM easy_auth_refresh_families
         WHERE family_id = $1
         FOR UPDATE`,
        [params.familyId],
      );
      const row = res.rows[0];
      if (row === undefined) {
        await client.query("COMMIT");
        return "not_found";
      }
      if (row.revoked_at !== null) {
        await client.query("COMMIT");
        return "revoked";
      }

      const family = parsePayload<RefreshFamily>(row.payload_json);
      if (!constantTimeEqual(row.current_token_hash, params.expectedCurrentHash)) {
        const revokedFamily: RefreshFamily = {
          ...family,
          revokedAt: params.rotatedAt,
          revokedReason: "reuse_detected",
        };
        await client.query(
          `UPDATE easy_auth_refresh_families
           SET revoked_at = $1, revoked_reason = $2, payload_json = $3::jsonb
           WHERE family_id = $4`,
          [params.rotatedAt, "reuse_detected", JSON.stringify(revokedFamily), params.familyId],
        );
        await client.query("COMMIT");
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

      await client.query(
        `UPDATE easy_auth_refresh_families
         SET current_token_hash = $1, expires_at = $2, payload_json = $3::jsonb
         WHERE family_id = $4`,
        [params.newTokenHash, clampedExpiresAt, JSON.stringify(updatedFamily), params.familyId],
      );
      await client.query(
        `INSERT INTO easy_auth_refresh_token_hashes (token_hash, family_id, absolute_expires_at)
         VALUES ($1, $2, $3)`,
        [params.newTokenHash, params.familyId, family.absoluteExpiresAt],
      );
      await client.query("COMMIT");
      return "rotated";
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  public async revokeFamily(familyId: string, reason: RefreshRevocationReason): Promise<void> {
    const now = this.nowSeconds();
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SET LOCAL statement_timeout = '3000ms'");
      const res = await client.query<{ payload_json: unknown; revoked_at: string | number | null }>(
        `SELECT payload_json, revoked_at FROM easy_auth_refresh_families WHERE family_id = $1 FOR UPDATE`,
        [familyId],
      );
      const row = res.rows[0];
      if (row !== undefined && row.revoked_at === null) {
        const family = parsePayload<RefreshFamily>(row.payload_json);
        const updated: RefreshFamily = { ...family, revokedAt: now, revokedReason: reason };
        await client.query(
          `UPDATE easy_auth_refresh_families SET revoked_at = $1, revoked_reason = $2, payload_json = $3::jsonb WHERE family_id = $4`,
          [now, reason, JSON.stringify(updated), familyId],
        );
      }
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }

  public async revokeAllUserFamilies(appId: string, subject: string): Promise<number> {
    const now = this.nowSeconds();
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SET LOCAL statement_timeout = '3000ms'");
      const res = await client.query<{ family_id: string; payload_json: unknown }>(
        `SELECT family_id, payload_json FROM easy_auth_refresh_families
         WHERE app_id = $1 AND subject = $2 AND revoked_at IS NULL
         FOR UPDATE`,
        [appId, subject],
      );
      for (const row of res.rows) {
        const family = parsePayload<RefreshFamily>(row.payload_json);
        const updated: RefreshFamily = { ...family, revokedAt: now, revokedReason: "logout_all" };
        await client.query(
          `UPDATE easy_auth_refresh_families SET revoked_at = $1, revoked_reason = $2, payload_json = $3::jsonb WHERE family_id = $4`,
          [now, "logout_all", JSON.stringify(updated), row.family_id],
        );
      }
      await client.query("COMMIT");
      return res.rows.length;
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
  }
}
