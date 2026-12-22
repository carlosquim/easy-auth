import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { sha256Hex, type OidcTransaction, type RefreshFamily } from "@easy-auth/core";
import {
  CONSUME_ONCE_LUA,
  POSTGRES_SCHEMA_SQL,
  PostgresStoreAdapter,
  ROTATE_REFRESH_LUA,
  RedisRateLimiter,
  RedisStoreAdapter,
  SLIDING_RATE_LIMIT_LUA,
  SqliteStoreAdapter,
  type PostgresClientLike,
  type PostgresPoolLike,
  type RedisEvalClient,
} from "../../src/index.js";

function makeSampleTx(now: number): OidcTransaction {
  return {
    txHash: sha256Hex("tx-secret-1"),
    appId: "app-1",
    provider: "google",
    state: "state-1",
    nonce: "nonce-1",
    upstreamCodeVerifier: "verif-1",
    upstreamRedirectUri: "https://auth.example/auth/callback",
    appRedirectUri: "https://app.example/cb",
    expiresAt: now + 600,
  };
}

function makeSampleFamily(now: number): RefreshFamily {
  return {
    familyId: "fam-1",
    appId: "app-1",
    subject: "google:sub-1",
    provider: "google",
    providerSub: "sub-1",
    identity: {
      canonicalSubject: "google:sub-1",
      provider: "google",
      providerSub: "sub-1",
      emailVerified: true,
      rawClaimsSummary: { iss: "https://accounts.google.com", aud: "cid" },
    },
    currentTokenHash: sha256Hex("rt-gen-1"),
    generation: 1,
    createdAt: now,
    expiresAt: now + 3600,
    absoluteExpiresAt: now + 86400,
  };
}

describe("Security: SQLite, Redis Lua, and Postgres FOR UPDATE Store Adapters (SEC-012, SEC-013)", () => {
  it("SqliteStoreAdapter enforces atomic single-use consume, rotation, reuse revocation, and logoutAll", async () => {
    const now = 1_700_000_000;
    const store = new SqliteStoreAdapter({ path: ":memory:", nowSeconds: () => now });

    const tx = makeSampleTx(now);
    await store.saveOidcTransaction(tx);
    assert.equal(await store.consumeOidcTransaction(tx.txHash, "wrong-state"), null);
    assert.equal(await store.consumeOidcTransaction(tx.txHash, tx.state), null); // already deleted on failed attempt

    await store.saveOidcTransaction(tx);
    const consumedTx = await store.consumeOidcTransaction(tx.txHash, tx.state);
    assert.equal(consumedTx?.nonce, "nonce-1");
    assert.equal(await store.consumeOidcTransaction(tx.txHash, tx.state), null);

    const fam = makeSampleFamily(now);
    await store.createRefreshFamily(fam);

    const gen2Hash = sha256Hex("rt-gen-2");
    const rot1 = await store.rotateRefreshToken({
      familyId: fam.familyId,
      expectedCurrentHash: fam.currentTokenHash,
      newTokenHash: gen2Hash,
      newExpiresAt: now + 3600,
      rotatedAt: now + 10,
    });
    assert.equal(rot1, "rotated");

    const lookupGen1 = await store.findFamilyByTokenHash(fam.currentTokenHash);
    assert.equal(lookupGen1?.isCurrent, false);
    const lookupGen2 = await store.findFamilyByTokenHash(gen2Hash);
    assert.equal(lookupGen2?.isCurrent, true);
    assert.equal(lookupGen2?.family.generation, 2);

    // Replay gen1 -> reuse_detected and family revoked
    const replay = await store.rotateRefreshToken({
      familyId: fam.familyId,
      expectedCurrentHash: fam.currentTokenHash,
      newTokenHash: sha256Hex("rt-gen-3"),
      newExpiresAt: now + 3600,
      rotatedAt: now + 20,
    });
    assert.equal(replay, "reuse_detected");
    const afterRevoke = await store.findFamilyByTokenHash(gen2Hash);
    assert.equal(afterRevoke?.family.revokedReason, "reuse_detected");

    // Second family for revokeAllUserFamilies
    const fam2: RefreshFamily = { ...fam, familyId: "fam-2", currentTokenHash: sha256Hex("rt-2-gen-1") };
    await store.createRefreshFamily(fam2);
    assert.equal(await store.revokeAllUserFamilies("app-1", "google:sub-1"), 1);

    store.close();
  });

  it("RedisStoreAdapter & RedisRateLimiter execute atomic Lua rotation, reuse revocation, and rate limits", async () => {
    const now = 1_700_000_000;
    const kv = new Map<string, string>();
    const sets = new Map<string, Set<string>>();
    const counters = new Map<string, { val: number; ttl: number }>();

    const mockRedis: RedisEvalClient = {
      async get(key) {
        return kv.get(key) ?? null;
      },
      async set(key, value) {
        kv.set(key, value);
      },
      async sadd(key, member) {
        let s = sets.get(key);
        if (s === undefined) {
          s = new Set();
          sets.set(key, s);
        }
        s.add(member);
      },
      async smembers(key) {
        return [...(sets.get(key) ?? [])];
      },
      async eval(script, keys, args) {
        if (script === CONSUME_ONCE_LUA) {
          const val = kv.get(keys[0]!) ?? null;
          kv.delete(keys[0]!);
          return val;
        }
        if (script === ROTATE_REFRESH_LUA) {
          const raw = kv.get(keys[0]!);
          if (raw === undefined) {
            return "not_found";
          }
          const fam = JSON.parse(raw) as RefreshFamily;
          if (fam.revokedAt !== undefined) {
            return "revoked";
          }
          if (fam.currentTokenHash !== args[0]) {
            const revoked = { ...fam, revokedAt: Number(args[3]), revokedReason: "reuse_detected" };
            kv.set(keys[0]!, JSON.stringify(revoked));
            return "reuse_detected";
          }
          const updated = {
            ...fam,
            currentTokenHash: String(args[1]),
            generation: fam.generation + 1,
            expiresAt: Math.min(Number(args[2]), fam.absoluteExpiresAt),
          };
          kv.set(keys[0]!, JSON.stringify(updated));
          kv.set(keys[1]!, String(args[4]));
          return "rotated";
        }
        if (script === SLIDING_RATE_LIMIT_LUA) {
          const k = keys[0]!;
          const win = Number(args[0]);
          const lim = Number(args[1]);
          const entry = counters.get(k) ?? { val: 0, ttl: win };
          entry.val += 1;
          counters.set(k, entry);
          if (entry.val > lim) {
            return [0, 0, entry.ttl];
          }
          return [1, lim - entry.val, entry.ttl];
        }
        throw new Error("Unknown Lua script");
      },
    };

    const store = new RedisStoreAdapter({ client: mockRedis, nowSeconds: () => now });
    const tx = makeSampleTx(now);
    await store.saveOidcTransaction(tx);
    assert.equal((await store.consumeOidcTransaction(tx.txHash, tx.state))?.nonce, "nonce-1");
    assert.equal(await store.consumeOidcTransaction(tx.txHash, tx.state), null);

    const fam = makeSampleFamily(now);
    await store.createRefreshFamily(fam);
    const gen2 = sha256Hex("rt-gen-2");
    assert.equal(
      await store.rotateRefreshToken({
        familyId: fam.familyId,
        expectedCurrentHash: fam.currentTokenHash,
        newTokenHash: gen2,
        newExpiresAt: now + 3600,
        rotatedAt: now + 5,
      }),
      "rotated",
    );
    assert.equal(
      await store.rotateRefreshToken({
        familyId: fam.familyId,
        expectedCurrentHash: fam.currentTokenHash,
        newTokenHash: sha256Hex("rt-gen-3"),
        newExpiresAt: now + 3600,
        rotatedAt: now + 10,
      }),
      "reuse_detected",
    );

    const rl = new RedisRateLimiter(mockRedis);
    assert.equal((await rl.consume("ip1", 2, 60)).allowed, true);
    assert.equal((await rl.consume("ip1", 2, 60)).allowed, true);
    assert.equal((await rl.consume("ip1", 2, 60)).allowed, false);
  });

  it("PostgresStoreAdapter issues parameterized FOR UPDATE locks and statement_timeout transactions", async () => {
    const now = 1_700_000_000;
    const executedSql: string[] = [];
    const families = new Map<string, { payload: RefreshFamily; currentHash: string; revokedAt: number | null; revokedReason: string | null }>();
    const hashes = new Map<string, string>();
    const codes = new Map<string, { payload: unknown; expiresAt: number }>();

    const makeClient = (): PostgresClientLike => ({
      async query(sql, params = []) {
        executedSql.push(sql.trim());
        const normalized = sql.trim().toUpperCase();
        if (normalized === "BEGIN" || normalized === "COMMIT" || normalized === "ROLLBACK" || normalized.startsWith("SET LOCAL")) {
          return { rows: [] };
        }
        if (normalized.startsWith("INSERT INTO EASY_AUTH_REFRESH_FAMILIES")) {
          const fam = JSON.parse(String(params[4])) as RefreshFamily;
          families.set(String(params[0]), {
            payload: fam,
            currentHash: String(params[3]),
            revokedAt: null,
            revokedReason: null,
          });
          return { rows: [], rowCount: 1 };
        }
        if (normalized.startsWith("INSERT INTO EASY_AUTH_REFRESH_TOKEN_HASHES")) {
          hashes.set(String(params[0]), String(params[1]));
          return { rows: [], rowCount: 1 };
        }
        if (normalized.includes("FROM EASY_AUTH_REFRESH_FAMILIES") && normalized.includes("FOR UPDATE")) {
          const row = families.get(String(params[0]));
          if (row === undefined) {
            return { rows: [] };
          }
          return {
            rows: [
              {
                payload_json: row.payload,
                current_token_hash: row.currentHash,
                revoked_at: row.revokedAt,
              } as never,
            ],
          };
        }
        if (normalized.startsWith("UPDATE EASY_AUTH_REFRESH_FAMILIES") && normalized.includes("SET CURRENT_TOKEN_HASH")) {
          const row = families.get(String(params[3]))!;
          row.currentHash = String(params[0]);
          row.payload = JSON.parse(String(params[2])) as RefreshFamily;
          return { rows: [], rowCount: 1 };
        }
        if (normalized.startsWith("UPDATE EASY_AUTH_REFRESH_FAMILIES") && normalized.includes("SET REVOKED_AT")) {
          const row = families.get(String(params[3]))!;
          row.revokedAt = Number(params[0]);
          row.revokedReason = String(params[1]);
          row.payload = JSON.parse(String(params[2])) as RefreshFamily;
          return { rows: [], rowCount: 1 };
        }
        return { rows: [] };
      },
      release() {},
    });

    const pool: PostgresPoolLike = {
      async connect() {
        return makeClient();
      },
      async query(sql, params = []) {
        executedSql.push(sql.trim());
        const normalized = sql.trim().toUpperCase();
        if (normalized.startsWith("CREATE TABLE")) {
          return { rows: [] };
        }
        if (normalized.startsWith("INSERT INTO EASY_AUTH_AUTH_CODES")) {
          codes.set(String(params[0]), { payload: JSON.parse(String(params[1])), expiresAt: Number(params[2]) });
          return { rows: [], rowCount: 1 };
        }
        if (normalized.startsWith("DELETE FROM EASY_AUTH_AUTH_CODES")) {
          const key = String(params[0]);
          const row = codes.get(key);
          codes.delete(key);
          if (row === undefined) {
            return { rows: [] };
          }
          return { rows: [{ payload_json: row.payload, expires_at: row.expiresAt } as never] };
        }
        return { rows: [] };
      },
    };

    const pgStore = new PostgresStoreAdapter({ pool, nowSeconds: () => now });
    await pgStore.ensureSchema();
    assert.ok(POSTGRES_SCHEMA_SQL.includes("easy_auth_refresh_families"));

    await pgStore.saveAuthCode({
      codeHash: sha256Hex("code-1"),
      appId: "app-1",
      appRedirectUri: "https://app.example/cb",
      identity: makeSampleFamily(now).identity,
      expiresAt: now + 60,
    });
    assert.ok((await pgStore.consumeAuthCode(sha256Hex("code-1"))) !== null);
    assert.equal(await pgStore.consumeAuthCode(sha256Hex("code-1")), null);

    const fam = makeSampleFamily(now);
    await pgStore.createRefreshFamily(fam);
    assert.equal(
      await pgStore.rotateRefreshToken({
        familyId: fam.familyId,
        expectedCurrentHash: fam.currentTokenHash,
        newTokenHash: sha256Hex("pg-gen-2"),
        newExpiresAt: now + 3600,
        rotatedAt: now + 5,
      }),
      "rotated",
    );
    assert.ok(executedSql.some((s) => s.includes("SET LOCAL statement_timeout = '3000ms'")));
    assert.ok(executedSql.some((s) => s.includes("FOR UPDATE")));
  });
});
