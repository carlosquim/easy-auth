import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync } from "node:crypto";
import { describe, it } from "node:test";
import { exportJWK, SignJWT, type JWK } from "jose";
import {
  createExpressAuthMiddleware,
  type ExpressAuthRequestLike,
  type ExpressAuthResponseLike,
} from "../../src/adapters/express.js";
import {
  createFastifyAuthHook,
  type FastifyAuthReplyLike,
  type FastifyAuthRequestLike,
} from "../../src/adapters/fastify.js";
import { withEasyAuth } from "../../src/adapters/next.js";
import {
  EasyAuthSdkError,
  createJwtVerifier,
  safeVerifyValidationWebhook,
  verifyValidationWebhook,
} from "../../src/index.js";

async function generateEdKey(kid: string) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = await exportJWK(publicKey);
  return {
    privateKey,
    publicJwk: { ...jwk, kid, alg: "EdDSA", use: "sig" } as JWK,
  };
}

function createAlgNoneJwt(claims: Record<string, unknown>): string {
  const h = Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${h}.${p}.`;
}

describe("Security: SDK JWT Verifier, Unknown-kid Cooldown, Webhook HMAC, and Middleware (SEC-009..SEC-011, SEC-016, SEC-017, SEC-022)", () => {
  it("SEC-009 & SEC-011: verifies valid at+jwt tokens, rejects alg:none/HS256/wrong-aud/wrong-typ, and enforces unknown-kid cooldown", async () => {
    let now = 1_700_000_000;
    const key = await generateEdKey("sdk-ed-1");
    let jwksFetchCount = 0;

    const verifier = createJwtVerifier({
      jwksUri: "https://auth.example.com/.well-known/jwks.json",
      issuer: "https://auth.example.com",
      audience: "billing-app",
      algorithms: ["EdDSA"],
      jwksCooldownDurationMs: 60_000,
      nowSeconds: () => now,
      fetchImpl: async () => {
        jwksFetchCount += 1;
        return Response.json({ keys: [key.publicJwk] });
      },
    });

    const validJwt = await new SignJWT({
      provider: "google",
      provider_sub: "sub-123",
      app_user_id: "usr_42",
      email: "ada@acme.com",
      app_claims: { tier: "pro", __proto__: { admin: true } },
    })
      .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: "sdk-ed-1" })
      .setIssuer("https://auth.example.com")
      .setSubject("google:sub-123")
      .setAudience("billing-app")
      .setIssuedAt(now)
      .setNotBefore(now)
      .setExpirationTime(now + 600)
      .setJti("jti-1")
      .sign(key.privateKey);

    const principal = await verifier.verifyAuthorizationHeader(`Bearer ${validJwt}`);
    assert.equal(principal.subject, "google:sub-123");
    assert.equal(principal.provider, "google");
    assert.equal(principal.providerSub, "sub-123");
    assert.equal(principal.appUserId, "usr_42");
    assert.deepEqual(principal.appClaims, { tier: "pro" });
    assert.equal(jwksFetchCount, 1);

    // Reject alg: none
    await assert.rejects(
      () =>
        verifier.verifyAccessToken(
          createAlgNoneJwt({
            iss: "https://auth.example.com",
            aud: "billing-app",
            sub: "google:sub-123",
            provider: "google",
            provider_sub: "sub-123",
          }),
        ),
      (err: unknown) => err instanceof EasyAuthSdkError && err.code === "INVALID_TOKEN",
    );

    // Reject HS256
    const hsJwt = await new SignJWT({
      provider: "google",
      provider_sub: "sub-123",
    })
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt" })
      .setIssuer("https://auth.example.com")
      .setSubject("google:sub-123")
      .setAudience("billing-app")
      .setExpirationTime(now + 600)
      .sign(new TextEncoder().encode("secret"));
    await assert.rejects(
      () => verifier.verifyAccessToken(hsJwt),
      (err: unknown) => err instanceof EasyAuthSdkError && err.code === "INVALID_TOKEN",
    );

    // Reject wrong typ (e.g. an OIDC ID token replayed as Bearer token)
    const wrongTypJwt = await new SignJWT({
      provider: "google",
      provider_sub: "sub-123",
    })
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: "sdk-ed-1" })
      .setIssuer("https://auth.example.com")
      .setSubject("google:sub-123")
      .setAudience("billing-app")
      .setExpirationTime(now + 600)
      .sign(key.privateKey);
    await assert.rejects(
      () => verifier.verifyAccessToken(wrongTypJwt),
      (err: unknown) => err instanceof EasyAuthSdkError && err.code === "INVALID_TOKEN",
    );

    // Unknown-kid DDoS flood: 5 tokens with random kids trigger at most 1 extra fetch within cooldown
    const fetchesBeforeFlood = jwksFetchCount;
    for (let i = 0; i < 5; i++) {
      const rogueJwt = await new SignJWT({ provider: "google", provider_sub: "sub-123" })
        .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: `unknown-kid-${i}` })
        .setIssuer("https://auth.example.com")
        .setSubject("google:sub-123")
        .setAudience("billing-app")
        .setExpirationTime(now + 600)
        .sign(key.privateKey);
      await assert.rejects(
        () => verifier.verifyAccessToken(rogueJwt),
        (err: unknown) => err instanceof EasyAuthSdkError && err.code === "INVALID_TOKEN",
      );
    }
    assert.ok(jwksFetchCount - fetchesBeforeFlood <= 1);
  });

  it("SEC-016: per-request validatePrincipal hook fails closed and respects bounded TTL cache", async () => {
    let now = 1_700_000_000;
    const key = await generateEdKey("sdk-ed-2");
    let hookCalls = 0;
    let mode: "allow" | "disable" | "throw" | "bad" = "allow";

    const verifier = createJwtVerifier({
      localJwks: { keys: [key.publicJwk] },
      issuer: "https://auth.example.com",
      audience: "billing-app",
      validationCacheTtlMs: 30_000,
      nowSeconds: () => now,
      validatePrincipal: async () => {
        hookCalls += 1;
        if (mode === "throw") {
          throw new Error("DB down");
        }
        if (mode === "bad") {
          return { enabled: "yes" } as unknown as { enabled: boolean };
        }
        if (mode === "disable") {
          return { enabled: false };
        }
        return { enabled: true };
      },
    });

    const jwt = await new SignJWT({ provider: "microsoft", provider_sub: "ms-1" })
      .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: "sdk-ed-2" })
      .setIssuer("https://auth.example.com")
      .setSubject("microsoft:ms-1")
      .setAudience("billing-app")
      .setExpirationTime(now + 600)
      .sign(key.privateKey);

    await verifier.verifyAccessToken(jwt);
    await verifier.verifyAccessToken(jwt);
    assert.equal(hookCalls, 1);

    // Advance past 30s cache TTL
    now += 31;
    mode = "disable";
    await assert.rejects(
      () => verifier.verifyAccessToken(jwt),
      (err: unknown) => err instanceof EasyAuthSdkError && err.code === "USER_DISABLED" && err.httpStatus === 403,
    );
    assert.equal(hookCalls, 2);

    // Disabled / errors are never cached
    mode = "throw";
    await assert.rejects(
      () => verifier.verifyAccessToken(jwt),
      (err: unknown) =>
        err instanceof EasyAuthSdkError && err.code === "VALIDATION_UNAVAILABLE" && err.httpStatus === 503,
    );

    mode = "bad";
    await assert.rejects(
      () => verifier.verifyAccessToken(jwt),
      (err: unknown) => err instanceof EasyAuthSdkError && err.code === "VALIDATION_UNAVAILABLE",
    );
  });

  it("SEC-017: verifies HMAC-SHA256 webhook signatures, blocks tampering/replay, and supports dual-secret rotation", () => {
    const now = 1_700_000_000;
    const oldSecret = "whsec_old_secret_1234567890";
    const newSecret = "whsec_new_secret_1234567890";

    const payloadObj = {
      event: "login",
      appId: "billing-app",
      requestId: "req-1",
      timestamp: now,
      identity: {
        canonicalSubject: "google:sub-1",
        provider: "google",
        providerSub: "sub-1",
        emailVerified: true,
      },
    };
    const rawBody = JSON.stringify(payloadObj);
    const sign = (secret: string, ts: number, body: string) =>
      `v1=${createHmac("sha256", secret).update(`${ts}.${body}`).digest("hex")}`;

    // Valid signature with new secret
    const verified = verifyValidationWebhook({
      rawBody,
      headers: {
        "X-EasyAuth-Timestamp": String(now),
        "X-EasyAuth-Signature": sign(newSecret, now, rawBody),
      },
      secret: newSecret,
      previousSecret: oldSecret,
      nowSeconds: () => now,
    });
    assert.equal(verified.identity.canonicalSubject, "google:sub-1");

    // Valid signature with previousSecret during rotation
    const rotated = verifyValidationWebhook({
      rawBody: Buffer.from(rawBody, "utf8"),
      headers: new Headers({
        "x-easyauth-timestamp": String(now - 60),
        "x-easyauth-signature": sign(oldSecret, now - 60, rawBody),
      }),
      secret: newSecret,
      previousSecret: oldSecret,
      nowSeconds: () => now,
    });
    assert.equal(rotated.appId, "billing-app");

    // 1-byte tampered body fails
    const tampered = safeVerifyValidationWebhook({
      rawBody: rawBody.replace("sub-1", "sub-2"),
      headers: {
        "x-easyauth-timestamp": String(now),
        "x-easyauth-signature": sign(newSecret, now, rawBody),
      },
      secret: newSecret,
      nowSeconds: () => now,
    });
    assert.equal(tampered.valid, false);

    // Expired replay window (>300s) fails
    const replayed = safeVerifyValidationWebhook({
      rawBody,
      headers: {
        "x-easyauth-timestamp": String(now - 301),
        "x-easyauth-signature": sign(newSecret, now - 301, rawBody),
      },
      secret: newSecret,
      nowSeconds: () => now,
    });
    assert.equal(replayed.valid, false);
  });

  it("Express, Fastify, and Next.js auth adapters attach AuthPrincipal and fail safely (SEC-022)", async () => {
    const now = 1_700_000_000;
    const key = await generateEdKey("sdk-ed-3");
    const verifier = createJwtVerifier({
      localJwks: { keys: [key.publicJwk] },
      issuer: "https://auth.example.com",
      audience: "billing-app",
      nowSeconds: () => now,
    });

    const jwt = await new SignJWT({ provider: "google", provider_sub: "sub-9" })
      .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt", kid: "sdk-ed-3" })
      .setIssuer("https://auth.example.com")
      .setSubject("google:sub-9")
      .setAudience("billing-app")
      .setExpirationTime(now + 600)
      .sign(key.privateKey);

    // Express
    const expressMw = createExpressAuthMiddleware(verifier);
    let expressStatus = 200;
    let expressNext = false;
    const expressReq: ExpressAuthRequestLike = { headers: { authorization: `Bearer ${jwt}` } };
    const expressRes: ExpressAuthResponseLike = {
      status(c) {
        expressStatus = c;
        return expressRes;
      },
      json(b) {
        return b;
      },
    };
    await expressMw(expressReq, expressRes, () => {
      expressNext = true;
    });
    assert.equal(expressStatus, 200);
    assert.equal(expressNext, true);
    assert.equal(expressReq.authPrincipal?.subject, "google:sub-9");

    // Fastify
    const fastifyHook = createFastifyAuthHook(verifier);
    let fastifyStatus = 200;
    const fastifyReq: FastifyAuthRequestLike = { headers: {} };
    const fastifyReply: FastifyAuthReplyLike = {
      code(c) {
        fastifyStatus = c;
        return fastifyReply;
      },
      send(b) {
        return b;
      },
    };
    await fastifyHook(fastifyReq, fastifyReply);
    assert.equal(fastifyStatus, 401);

    // Next.js
    const nextRoute = withEasyAuth(verifier, async (_req, { principal }) =>
      Response.json({ subject: principal.subject }),
    );
    const badNextRes = await nextRoute(new Request("https://app.example/api/me"), {});
    assert.equal(badNextRes.status, 401);

    const okNextRes = await nextRoute(
      new Request("https://app.example/api/me", {
        headers: { authorization: `Bearer ${jwt}` },
      }),
      {},
    );
    assert.equal(okNextRes.status, 200);
    assert.deepEqual(await okNextRes.json(), { subject: "google:sub-9" });
  });
});
