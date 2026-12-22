import {
  constantTimeEqual,
  type AuthCodeRecord,
  type OidcTransaction,
  type PrimitiveClaimValue,
  type RefreshFamily,
  type RefreshRevocationReason,
  type StoreAdapter,
} from "@easy-auth/core";
import type { RateLimitResult, RateLimiter } from "../types.js";

/** Minimal driver-agnostic Redis client interface compatible with `ioredis` and `node-redis`. */
export interface RedisEvalClient {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  sadd(key: string, member: string, ttlSeconds: number): Promise<void>;
  smembers(key: string): Promise<readonly string[]>;
  eval(script: string, keys: readonly string[], args: readonly (string | number)[]): Promise<unknown>;
}

/** Wraps an `ioredis`-compatible client (`client.eval(script, numKeys, ...keys, ...args)`). */
export function createIoredisClientAdapter(client: {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, mode: "EX", duration: number): Promise<unknown>;
  sadd(key: string, ...members: string[]): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  smembers(key: string): Promise<string[]>;
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
}): RedisEvalClient {
  return {
    get: (key) => client.get(key),
    set: async (key, value, ttlSeconds) => {
      await client.set(key, value, "EX", Math.max(1, ttlSeconds));
    },
    sadd: async (key, member, ttlSeconds) => {
      await client.sadd(key, member);
      await client.expire(key, Math.max(1, ttlSeconds));
    },
    smembers: (key) => client.smembers(key),
    eval: (script, keys, args) => client.eval(script, keys.length, ...keys, ...args),
  };
}

/** Atomic GET + DEL Lua script preventing single-use replay race conditions. */
export const CONSUME_ONCE_LUA = `
local val = redis.call("GET", KEYS[1])
if not val then
  return nil
end
redis.call("DEL", KEYS[1])
return val
`;

/**
 * Atomic CAS refresh rotation + reuse-detection Lua script (SEC-013).
 * KEYS[1]: familyKey (`prefix:fam:<familyId>`)
 * KEYS[2]: newHashKey (`prefix:rth:<newTokenHash>`)
 * ARGV[1]: expectedCurrentHash
 * ARGV[2]: newTokenHash
 * ARGV[3]: newExpiresAt
 * ARGV[4]: rotatedAt
 * ARGV[5]: familyId
 * ARGV[6]: hashTtlSeconds
 * ARGV[7]: optional updated appUserId (empty string = unchanged)
 * ARGV[8]: optional updated appClaims JSON (empty string = unchanged)
 */
export const ROTATE_REFRESH_LUA = `
local raw = redis.call("GET", KEYS[1])
if not raw then
  return "not_found"
end
local fam = cjson.decode(raw)
if fam.revokedAt ~= nil then
  return "revoked"
end
if fam.currentTokenHash ~= ARGV[1] then
  fam.revokedAt = tonumber(ARGV[4])
  fam.revokedReason = "reuse_detected"
  local ttl = math.max(1, tonumber(ARGV[6]))
  redis.call("SET", KEYS[1], cjson.encode(fam), "EX", ttl)
  return "reuse_detected"
end
fam.currentTokenHash = ARGV[2]
fam.generation = tonumber(fam.generation) + 1
local newExp = tonumber(ARGV[3])
local absExp = tonumber(fam.absoluteExpiresAt)
if newExp > absExp then
  fam.expiresAt = absExp
else
  fam.expiresAt = newExp
end
if ARGV[7] ~= "" then
  fam.appUserId = ARGV[7]
end
if ARGV[8] ~= "" then
  fam.appClaims = cjson.decode(ARGV[8])
end
local ttl = math.max(1, tonumber(ARGV[6]))
redis.call("SET", KEYS[1], cjson.encode(fam), "EX", ttl)
redis.call("SET", KEYS[2], ARGV[5], "EX", ttl)
return "rotated"
`;

/** Atomic distributed rate-limiting Lua script (prevents TOCTOU race). */
export const SLIDING_RATE_LIMIT_LUA = `
local current = redis.call("INCR", KEYS[1])
if tonumber(current) == 1 then
  redis.call("EXPIRE", KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call("TTL", KEYS[1])
if tonumber(ttl) < 0 then
  ttl = tonumber(ARGV[1])
end
local limit = tonumber(ARGV[2])
local remaining = math.max(0, limit - tonumber(current))
if tonumber(current) > limit then
  return {0, 0, ttl}
end
return {1, remaining, ttl}
`;

export interface RedisStoreOptions {
  readonly client: RedisEvalClient;
  readonly keyPrefix?: string | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

/**
 * Distributed Redis `StoreAdapter` using atomic Lua scripts for single-use code consumption
 * and CAS refresh token rotation with reuse detection (SEC-012, SEC-013).
 */
export class RedisStoreAdapter implements StoreAdapter {
  private readonly client: RedisEvalClient;
  private readonly prefix: string;
  private readonly nowSeconds: () => number;

  public constructor(options: RedisStoreOptions) {
    this.client = options.client;
    this.prefix = options.keyPrefix ?? "easyauth";
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  private txKey(txHash: string): string {
    return `${this.prefix}:tx:${txHash}`;
  }

  private codeKey(codeHash: string): string {
    return `${this.prefix}:code:${codeHash}`;
  }

  private familyKey(familyId: string): string {
    return `${this.prefix}:fam:${familyId}`;
  }

  private hashKey(tokenHash: string): string {
    return `${this.prefix}:rth:${tokenHash}`;
  }

  private userFamiliesKey(appId: string, subject: string): string {
    return `${this.prefix}:ufam:${appId}:${subject}`;
  }

  public async saveOidcTransaction(tx: OidcTransaction): Promise<void> {
    const ttl = Math.max(1, tx.expiresAt - this.nowSeconds());
    await this.client.set(this.txKey(tx.txHash), JSON.stringify(tx), ttl);
  }

  public async consumeOidcTransaction(txHash: string, state: string): Promise<OidcTransaction | null> {
    const raw = await this.client.eval(CONSUME_ONCE_LUA, [this.txKey(txHash)], []);
    if (typeof raw !== "string" || raw.length === 0) {
      return null;
    }
    const tx = JSON.parse(raw) as OidcTransaction;
    if (tx.expiresAt <= this.nowSeconds() || !constantTimeEqual(tx.state, state)) {
      return null;
    }
    return tx;
  }

  public async saveAuthCode(record: AuthCodeRecord): Promise<void> {
    const ttl = Math.max(1, record.expiresAt - this.nowSeconds());
    await this.client.set(this.codeKey(record.codeHash), JSON.stringify(record), ttl);
  }

  public async consumeAuthCode(codeHash: string): Promise<AuthCodeRecord | null> {
    const raw = await this.client.eval(CONSUME_ONCE_LUA, [this.codeKey(codeHash)], []);
    if (typeof raw !== "string" || raw.length === 0) {
      return null;
    }
    const record = JSON.parse(raw) as AuthCodeRecord;
    if (record.expiresAt <= this.nowSeconds()) {
      return null;
    }
    return record;
  }

  public async createRefreshFamily(family: RefreshFamily): Promise<void> {
    const ttl = Math.max(1, family.absoluteExpiresAt - this.nowSeconds());
    await this.client.set(this.familyKey(family.familyId), JSON.stringify(family), ttl);
    await this.client.set(this.hashKey(family.currentTokenHash), family.familyId, ttl);
    await this.client.sadd(this.userFamiliesKey(family.appId, family.subject), family.familyId, ttl);
  }

  public async findFamilyByTokenHash(
    tokenHash: string,
  ): Promise<{ readonly family: RefreshFamily; readonly isCurrent: boolean } | null> {
    const familyId = await this.client.get(this.hashKey(tokenHash));
    if (familyId === null || familyId.length === 0) {
      return null;
    }
    const raw = await this.client.get(this.familyKey(familyId));
    if (raw === null || raw.length === 0) {
      return null;
    }
    const family = JSON.parse(raw) as RefreshFamily;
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
    const raw = await this.client.get(this.familyKey(params.familyId));
    if (raw === null) {
      return "not_found";
    }
    const existing = JSON.parse(raw) as RefreshFamily;
    const ttl = Math.max(1, existing.absoluteExpiresAt - params.rotatedAt);

    const status = await this.client.eval(
      ROTATE_REFRESH_LUA,
      [this.familyKey(params.familyId), this.hashKey(params.newTokenHash)],
      [
        params.expectedCurrentHash,
        params.newTokenHash,
        params.newExpiresAt,
        params.rotatedAt,
        params.familyId,
        ttl,
        params.appUserId ?? "",
        params.appClaims !== undefined ? JSON.stringify(params.appClaims) : "",
      ],
    );

    if (status === "rotated" || status === "reuse_detected" || status === "revoked" || status === "not_found") {
      return status;
    }
    return "revoked";
  }

  public async revokeFamily(familyId: string, reason: RefreshRevocationReason): Promise<void> {
    const raw = await this.client.get(this.familyKey(familyId));
    if (raw === null) {
      return;
    }
    const family = JSON.parse(raw) as RefreshFamily;
    if (family.revokedAt !== undefined) {
      return;
    }
    const now = this.nowSeconds();
    const updated: RefreshFamily = {
      ...family,
      revokedAt: now,
      revokedReason: reason,
    };
    const ttl = Math.max(1, family.absoluteExpiresAt - now);
    await this.client.set(this.familyKey(familyId), JSON.stringify(updated), ttl);
  }

  public async revokeAllUserFamilies(appId: string, subject: string): Promise<number> {
    const familyIds = await this.client.smembers(this.userFamiliesKey(appId, subject));
    let count = 0;
    for (const familyId of familyIds) {
      const raw = await this.client.get(this.familyKey(familyId));
      if (raw === null) {
        continue;
      }
      const family = JSON.parse(raw) as RefreshFamily;
      if (family.revokedAt === undefined) {
        await this.revokeFamily(familyId, "logout_all");
        count += 1;
      }
    }
    return count;
  }
}

/** Distributed Redis rate limiter backed by atomic `SLIDING_RATE_LIMIT_LUA`. */
export class RedisRateLimiter implements RateLimiter {
  private readonly client: RedisEvalClient;
  private readonly prefix: string;

  public constructor(client: RedisEvalClient, keyPrefix = "easyauth:rl") {
    this.client = client;
    this.prefix = keyPrefix;
  }

  public async consume(key: string, limit: number, windowSeconds: number): Promise<RateLimitResult> {
    const raw = (await this.client.eval(
      SLIDING_RATE_LIMIT_LUA,
      [`${this.prefix}:${key}`],
      [windowSeconds, limit],
    )) as [number, number, number];
    return {
      allowed: raw[0] === 1,
      remaining: raw[1],
      resetAfterSeconds: raw[2],
    };
  }
}
