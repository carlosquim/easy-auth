import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  EasyAuthEngine,
  EasyAuthError,
  InMemoryAppConfigProvider,
  MemoryStoreAdapter,
  computePkceChallengeS256,
  isRestrictedIpAddress,
  randomBase64Url,
  runUserValidation,
  signWebhookPayload,
} from "../../src/index.js";
import { MemoryAuditLogger, createBaseAppConfig, createMockIdp } from "../helpers/mock-idp.js";

describe("Security: Backend User Validation, Webhook HMAC, SSRF, and Safe Errors (SEC-016..SEC-018, SEC-022)", () => {
  it("SEC-016 & SEC-017: signs HMAC-SHA256 webhook and fails closed on disabled user, HTTP 500, bad JSON, or timeout", async () => {
    const now = 1_700_000_000;
    const webhookSecret = "whsec_super_secret_key_for_hmac_256";
    let webhookBehavior: "allow" | "disable" | "error500" | "bad_schema" | "timeout" = "allow";
    let lastHeaders: Record<string, string> = {};
    let lastRawBody = "";

    const idp = await createMockIdp({ nowSeconds: () => now });
    const combinedFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === "https://app-one.example/internal/validate-user") {
        lastHeaders = {};
        const h = new Headers(init?.headers);
        h.forEach((v, k) => {
          lastHeaders[k] = v;
        });
        lastRawBody = String(init?.body ?? "");

        if (webhookBehavior === "error500") {
          return new Response("internal error", { status: 500 });
        }
        if (webhookBehavior === "bad_schema") {
          return Response.json({ enabled: "yes" });
        }
        if (webhookBehavior === "timeout") {
          throw new DOMException("Timed out", "TimeoutError");
        }
        if (webhookBehavior === "disable") {
          return Response.json({ enabled: false, reason: "suspended" });
        }
        return Response.json({ enabled: true, appUserId: "usr_99", claims: { plan: "pro" } });
      }
      return idp.fetchImpl(input, init);
    };

    const { config: base } = await createBaseAppConfig({
      validation: {
        mode: "webhook",
        url: "https://app-one.example/internal/validate-user",
        secret: webhookSecret,
        timeoutMs: 1000,
      },
    });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([base]),
      store,
      fetchImpl: combinedFetch,
      nowSeconds: () => now,
    });

    // 1. Login succeeds when enabled: true and emits valid HMAC signature
    const verifier = randomBase64Url(32);
    const start = await engine.startLogin("app-one", {
      provider: "google",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: computePkceChallengeS256(verifier),
    });
    const upstreamCode = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });
    const cb = await engine.completeCallback("app-one", {
      txSecret: start.txSecret,
      callbackParams: new URLSearchParams({ code: upstreamCode, state: start.state }),
    });
    const expectedSig = signWebhookPayload(webhookSecret, Number(lastHeaders["x-easyauth-timestamp"]), lastRawBody);
    assert.equal(lastHeaders["x-easyauth-signature"], expectedSig);

    const easyCode = new URL(cb.redirectUrl).searchParams.get("code")!;
    const session = await engine.exchangeAuthCode("app-one", {
      code: easyCode,
      redirectUri: "https://app-one.example/callback",
      codeVerifier: verifier,
    });

    // 2. Transient HTTP 500 on refresh fails closed WITHOUT revoking or rotating the refresh token
    webhookBehavior = "error500";
    await assert.rejects(
      () => engine.refreshSession("app-one", session.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );

    // 3. Malformed schema on refresh fails closed WITHOUT revoking
    webhookBehavior = "bad_schema";
    await assert.rejects(
      () => engine.refreshSession("app-one", session.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );

    // 4. Timeout fails closed
    webhookBehavior = "timeout";
    await assert.rejects(
      () => engine.refreshSession("app-one", session.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );

    // 5. enabled: false on refresh denies access AND revokes the refresh family!
    webhookBehavior = "disable";
    await assert.rejects(
      () => engine.refreshSession("app-one", session.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "USER_DISABLED",
    );
    webhookBehavior = "allow";
    await assert.rejects(
      () => engine.refreshSession("app-one", session.refreshToken),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SESSION_REVOKED",
    );

    // 6. enabled: false at login rejects before creating any easy_code
    webhookBehavior = "disable";
    const start2 = await engine.startLogin("app-one", {
      provider: "google",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: computePkceChallengeS256(randomBase64Url(32)),
    });
    const code2 = idp.issueMockCode({ provider: "google", authorizeUrl: start2.authorizeUrl });
    await assert.rejects(
      () =>
        engine.completeCallback("app-one", {
          txSecret: start2.txSecret,
          callbackParams: new URLSearchParams({ code: code2, state: start2.state }),
        }),
      (err: unknown) =>
        err instanceof EasyAuthError &&
        err.code === "USER_DISABLED" &&
        err.oauthError === "user_disabled" &&
        err.callbackContext?.appRedirectUri === "https://app-one.example/callback",
    );
  });

  it("SEC-018: blocks SSRF targets (cloud metadata, RFC1918, IPv4-mapped IPv6, DNS private resolution, and redirects)", async () => {
    assert.equal(isRestrictedIpAddress("169.254.169.254").restricted, true);
    assert.equal(isRestrictedIpAddress("::ffff:169.254.169.254").restricted, true);
    assert.equal(isRestrictedIpAddress("::ffff:a9fe:a9fe").restricted, true);
    assert.equal(isRestrictedIpAddress("10.0.0.5").restricted, true);
    assert.equal(isRestrictedIpAddress("192.168.1.10").restricted, true);
    assert.equal(isRestrictedIpAddress("93.184.216.34").restricted, false);

    const { config: base } = await createBaseAppConfig();
    const dummyIdentity = {
      canonicalSubject: "google:sub-1" as const,
      provider: "google" as const,
      providerSub: "sub-1",
      emailVerified: true,
      rawClaimsSummary: { iss: "https://accounts.google.com", aud: "google-client-id" },
    };

    // Literal metadata IP blocked
    await assert.rejects(
      () =>
        runUserValidation(
          {
            ...base,
            validation: {
              mode: "webhook",
              url: "https://169.254.169.254/latest/meta-data",
              secret: "whsec_super_secret_key_for_hmac_256",
            },
          },
          "login",
          dummyIdentity,
          { fetchImpl: async () => Response.json({ enabled: true }) },
        ),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SSRF_BLOCKED",
    );

    // DNS resolving to private IP blocked
    await assert.rejects(
      () =>
        runUserValidation(
          {
            ...base,
            validation: {
              mode: "webhook",
              url: "https://internal.evil.example/hook",
              secret: "whsec_super_secret_key_for_hmac_256",
            },
          },
          "login",
          dummyIdentity,
          {
            dnsLookup: async () => [{ address: "10.20.30.40", family: 4 }],
            fetchImpl: async () => Response.json({ enabled: true }),
          },
        ),
      (err: unknown) => err instanceof EasyAuthError && err.code === "SSRF_BLOCKED",
    );

    // Redirect attempt (`redirect: "error"`) verified and blocked
    let observedRedirectMode: RequestInit["redirect"] | undefined;
    await assert.rejects(
      () =>
        runUserValidation(
          {
            ...base,
            validation: {
              mode: "webhook",
              url: "https://app-one.example/hook",
              secret: "whsec_super_secret_key_for_hmac_256",
            },
          },
          "login",
          dummyIdentity,
          {
            fetchImpl: async (_url, init) => {
              observedRedirectMode = init?.redirect;
              throw new TypeError("unexpected redirect");
            },
          },
        ),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );
    assert.equal(observedRedirectMode, "error");
  });

  it("SEC-022: never leaks clientSecret, webhook secret, or raw tokens in public error JSON or audit logs", async () => {
    const now = 1_700_000_000;
    const { config } = await createBaseAppConfig({
      validation: {
        mode: "webhook",
        url: "https://app-one.example/hook",
        secret: "whsec_ultra_secret_never_log_me_1234",
      },
    });
    const audit = new MemoryAuditLogger();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config], audit),
      store: new MemoryStoreAdapter(() => now),
      fetchImpl: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url === "https://app-one.example/hook") {
          return new Response("boom", { status: 500 });
        }
        return idp.fetchImpl(input, init);
      },
      auditLogger: audit,
      nowSeconds: () => now,
    });

    const start = await engine.startLogin("app-one", {
      provider: "google",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: computePkceChallengeS256(randomBase64Url(32)),
    });
    const code = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });

    let caught: EasyAuthError | undefined;
    try {
      await engine.completeCallback("app-one", {
        txSecret: start.txSecret,
        callbackParams: new URLSearchParams({ code, state: start.state }),
      });
    } catch (err) {
      if (err instanceof EasyAuthError) {
        caught = err;
      }
    }
    assert.ok(caught);
    const serialized = JSON.stringify({
      publicJson: caught.toPublicJSON(),
      auditEvents: audit.events,
    });
    assert.equal(serialized.includes("google-client-secret-top-secret"), false);
    assert.equal(serialized.includes("whsec_ultra_secret_never_log_me_1234"), false);
  });

  it("SEC-010 & SEC-016: rejects oversized app_claims (>16 keys or >2KB) and failing/timing-out adapters", async () => {
    const { config: base } = await createBaseAppConfig();
    const dummyIdentity = {
      canonicalSubject: "google:sub-1" as const,
      provider: "google" as const,
      providerSub: "sub-1",
      emailVerified: true,
      rawClaimsSummary: { iss: "https://accounts.google.com", aud: "google-client-id" },
    };

    const tooManyKeys: Record<string, string> = {};
    for (let i = 0; i < 17; i++) {
      tooManyKeys[`k${i}`] = "v";
    }
    await assert.rejects(
      () =>
        runUserValidation(
          {
            ...base,
            validation: {
              mode: "adapter",
              validator: { async validate() { return { enabled: true, claims: tooManyKeys }; } },
            },
          },
          "login",
          dummyIdentity,
        ),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );

    await assert.rejects(
      () =>
        runUserValidation(
          {
            ...base,
            validation: {
              mode: "adapter",
              validator: { async validate() { return { enabled: true, claims: { big: "x".repeat(2050) } }; } },
            },
          },
          "login",
          dummyIdentity,
        ),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );

    await assert.rejects(
      () =>
        runUserValidation(
          {
            ...base,
            validation: {
              mode: "adapter",
              timeoutMs: 100,
              validator: {
                async validate() {
                  await new Promise((resolve) => setTimeout(resolve, 250));
                  return { enabled: true };
                },
              },
            },
          },
          "login",
          dummyIdentity,
        ),
      (err: unknown) => err instanceof EasyAuthError && err.code === "VALIDATION_UNAVAILABLE",
    );
  });
});
