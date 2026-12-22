import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SignJWT, createLocalJWKSet, jwtVerify } from "jose";
import {
  EasyAuthEngine,
  EasyAuthError,
  InMemoryAppConfigProvider,
  MemoryStoreAdapter,
  computePkceChallengeS256,
  randomBase64Url,
} from "../../src/index.js";
import {
  MemoryAuditLogger,
  createAlgNoneJwt,
  createBaseAppConfig,
  createMockIdp,
  generateEd25519Key,
  generateRsaKey,
} from "../helpers/mock-idp.js";

async function loginToSession(
  engine: EasyAuthEngine,
  idp: Awaited<ReturnType<typeof createMockIdp>>,
  appId = "app-one",
) {
  const verifier = randomBase64Url(32);
  const start = await engine.startLogin(appId, {
    provider: "google",
    upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
    appRedirectUri: "https://app-one.example/callback",
    spaCodeChallengeMethod: "S256",
    spaCodeChallenge: computePkceChallengeS256(verifier),
  });
  const code = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });
  const cb = await engine.completeCallback(appId, {
    txSecret: start.txSecret,
    callbackParams: new URLSearchParams({ code, state: start.state }),
  });
  const easyCode = new URL(cb.redirectUrl).searchParams.get("code")!;
  return engine.exchangeAuthCode(appId, {
    code: easyCode,
    redirectUri: "https://app-one.example/callback",
    codeVerifier: verifier,
  });
}

describe("Security: Access JWTs, JWKS Rotation, and Refresh Token Rotation (SEC-009..SEC-015)", () => {
  it("SEC-009 & SEC-010: enforces JWT algorithms/TTL bounds and isolates app_claims from reserved claims", async () => {
    const now = 1_700_000_000;
    const { config: base } = await createBaseAppConfig();

    // TTL outside [60, 900] must fail config validation
    assert.throws(
      () =>
        new InMemoryAppConfigProvider([
          { ...base, tokens: { ...base.tokens, accessTokenTtlSeconds: 901 } },
        ]),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_CONFIG",
    );

    const cfgWithClaims = {
      ...base,
      validation: {
        mode: "adapter" as const,
        validator: {
          async validate() {
            return {
              enabled: true,
              appUserId: "internal_42",
              claims: {
                // Attempt to collide with reserved claim names inside app_claims
                sub: "hijacked-admin",
                aud: "other-app",
                tier: "enterprise",
              },
            };
          },
        },
      },
    };

    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([cfgWithClaims]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const session = await loginToSession(engine, idp);
    const jwks = await engine.getJwks("app-one");
    const localJwks = createLocalJWKSet({ keys: [...jwks.keys] });

    const verified = await jwtVerify(session.accessToken, localJwks, {
      algorithms: ["EdDSA"],
      issuer: base.issuer,
      audience: "app-one",
      currentDate: new Date(now * 1000),
    });

    assert.equal(verified.payload.sub, "google:google-sub-123");
    assert.equal(verified.payload.aud, "app-one");
    assert.equal(verified.payload["app_user_id"], "internal_42");
    assert.deepEqual(verified.payload["app_claims"], {
      sub: "hijacked-admin",
      aud: "other-app",
      tier: "enterprise",
    });

    // Reject cross-app audience replay
    await assert.rejects(() =>
      jwtVerify(session.accessToken, localJwks, {
        algorithms: ["EdDSA"],
        issuer: base.issuer,
        audience: "different-app",
        currentDate: new Date(now * 1000),
      }),
    );

    // Reject alg: none and HS256 confusion
    const noneJwt = createAlgNoneJwt({ sub: "google:google-sub-123", iss: base.issuer, aud: "app-one" });
    await assert.rejects(() => jwtVerify(noneJwt, localJwks, { algorithms: ["EdDSA"] }));

    const hsJwt = await new SignJWT({ sub: "google:google-sub-123", iss: base.issuer, aud: "app-one" })
      .setProtectedHeader({ alg: "HS256" })
      .sign(new TextEncoder().encode("public-key-bytes"));
    await assert.rejects(() => jwtVerify(hsJwt, localJwks, { algorithms: ["EdDSA"] }));
  });

  it("SEC-011: strips private keys from JWKS and supports overlap key rotation", async () => {
    const now = 1_700_000_000;
    const oldKey = await generateEd25519Key("kid-old");
    const newKey = await generateEd25519Key("kid-new");
    const { config: base } = await createBaseAppConfig();

    const cfgOldActive = {
      ...base,
      tokens: {
        ...base.tokens,
        signingKeys: [{ kid: "kid-old", alg: "EdDSA" as const, active: true, privateKey: oldKey.privatePem }],
      },
    };

    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const oldEngine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([cfgOldActive]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });
    const sessionIssuedBeforeRotation = await loginToSession(oldEngine, idp);

    // Rotate: kid-new is active, kid-old stays in JWKS as verify-only (publicKey only)
    const cfgRotated = {
      ...base,
      tokens: {
        ...base.tokens,
        signingKeys: [
          { kid: "kid-old", alg: "EdDSA" as const, active: false, publicKey: oldKey.publicPem },
          { kid: "kid-new", alg: "EdDSA" as const, active: true, privateKey: newKey.privatePem },
        ],
      },
    };
    const rotatedEngine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([cfgRotated]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const jwks = await rotatedEngine.getJwks("app-one");
    assert.equal(jwks.keys.length, 2);
    for (const k of jwks.keys) {
      assert.equal((k as Record<string, unknown>)["d"], undefined);
    }

    const jwksResolver = createLocalJWKSet({ keys: [...jwks.keys] });
    const verifiedOld = await jwtVerify(sessionIssuedBeforeRotation.accessToken, jwksResolver, {
      algorithms: ["EdDSA"],
      issuer: base.issuer,
      audience: "app-one",
      currentDate: new Date(now * 1000),
    });
    assert.equal(verifiedOld.protectedHeader.kid, "kid-old");
  });

  it("SEC-012 & SEC-013: stores SHA-256 hashes only and revokes entire family on refresh reuse or concurrent race", async () => {
    const now = 1_700_000_000;
    const { config } = await createBaseAppConfig();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const audit = new MemoryAuditLogger();
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      auditLogger: audit,
      nowSeconds: () => now,
    });

    const gen1 = await loginToSession(engine, idp);

    // SEC-012: Verify raw refresh token is never persisted in store
    const snap = store.snapshotForTests();
    assert.equal(snap.families.length, 1);
    assert.notEqual(snap.families[0]!.currentTokenHash, gen1.refreshToken);
    assert.ok(!snap.tokenHashKeys.includes(gen1.refreshToken));

    // Legitimate rotation gen1 -> gen2
    const gen2 = await engine.refreshSession("app-one", gen1.refreshToken);
    assert.notEqual(gen2.refreshToken, gen1.refreshToken);

    // Replay gen1 -> SEC-013 reuse detection revokes entire family
    await assert.rejects(
      () => engine.refreshSession("app-one", gen1.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "TOKEN_REUSE_DETECTED",
    );
    assert.ok(audit.events.some((e) => e.event === "refresh_reuse_detected" && e.familyId === gen1.familyId));

    // Subsequent attempt with valid gen2 fails because family was revoked
    await assert.rejects(
      () => engine.refreshSession("app-one", gen2.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SESSION_REVOKED",
    );

    // Concurrent race test: two parallel refreshes on the same gen1 token
    const raceStart = await loginToSession(engine, idp);
    const raceResults = await Promise.allSettled([
      engine.refreshSession("app-one", raceStart.refreshToken),
      engine.refreshSession("app-one", raceStart.refreshToken),
    ]);
    const fulfilled = raceResults.filter((r) => r.status === "fulfilled");
    const rejected = raceResults.filter((r) => r.status === "rejected");
    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 1);
    assert.ok(
      rejected[0]!.reason instanceof EasyAuthError &&
        (rejected[0]!.reason.code === "TOKEN_REUSE_DETECTED" || rejected[0]!.reason.code === "SESSION_REVOKED"),
    );
  });

  it("SEC-015: enforces sliding idle TTL, absolute maximum session TTL, logout, and logoutAll", async () => {
    let now = 1_700_000_000;
    const { config: base } = await createBaseAppConfig();
    const config = {
      ...base,
      tokens: {
        ...base.tokens,
        refreshIdleTtlSeconds: 100,
        refreshAbsoluteTtlSeconds: 250,
      },
    };
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const s1 = await loginToSession(engine, idp);
    now += 80;
    const s2 = await engine.refreshSession("app-one", s1.refreshToken);
    now += 80;
    const s3 = await engine.refreshSession("app-one", s2.refreshToken);

    // Now at +160s (<250s), advance +95s => +255s (> absolute 250s even though idle would be +100s)
    now += 95;
    await assert.rejects(
      () => engine.refreshSession("app-one", s3.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SESSION_EXPIRED",
    );

    // Logout & logoutAll
    const a = await loginToSession(engine, idp);
    const b = await loginToSession(engine, idp);
    await engine.logout("app-one", a.refreshToken);
    await assert.rejects(
      () => engine.refreshSession("app-one", a.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SESSION_REVOKED",
    );
    const revokedCount = await engine.logoutAll("app-one", b.user.subject);
    assert.equal(revokedCount, 1);
    await assert.rejects(
      () => engine.refreshSession("app-one", b.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SESSION_REVOKED",
    );
  });

  it("SEC-009 & cross-app isolation: supports RS256 signing and blocks cross-app refresh tokens", async () => {
    const now = 1_700_000_000;
    const rsaKey = await generateRsaKey("app-rsa-1");
    const { config: appOneBase } = await createBaseAppConfig();
    const appOne = {
      ...appOneBase,
      tokens: {
        ...appOneBase.tokens,
        signingKeys: [{ kid: "app-rsa-1", alg: "RS256" as const, active: true, privateKey: rsaKey.privatePem }],
      },
    };
    const { config: appTwoBase } = await createBaseAppConfig({
      appId: "app-two",
      issuer: "https://auth.app-two.example",
      redirectUris: ["https://app-two.example/callback"],
    });

    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([appOne, appTwoBase]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const session = await loginToSession(engine, idp, "app-one");
    const jwks = await engine.getJwks("app-one");
    const verified = await jwtVerify(session.accessToken, createLocalJWKSet({ keys: [...jwks.keys] }), {
      algorithms: ["RS256"],
      issuer: appOne.issuer,
      audience: "app-one",
      currentDate: new Date(now * 1000),
    });
    assert.equal(verified.protectedHeader.alg, "RS256");

    // Cross-app refresh attempt must fail
    await assert.rejects(
      () => engine.refreshSession("app-two", session.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_REFRESH_TOKEN",
    );
  });
});
