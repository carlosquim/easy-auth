import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SignJWT } from "jose";
import {
  EasyAuthEngine,
  EasyAuthError,
  InMemoryAppConfigProvider,
  MemoryStoreAdapter,
  computePkceChallengeS256,
  randomBase64Url,
} from "../../src/index.js";
import { createAlgNoneJwt, createBaseAppConfig, createMockIdp } from "../helpers/mock-idp.js";

describe("Security: OIDC, PKCE, CSRF, Redirects, and Identity Isolation (SEC-001..SEC-008)", () => {
  it("SEC-001: requires S256 PKCE on login and verifies code_verifier on /auth/token", async () => {
    let now = 1_700_000_000;
    const { config } = await createBaseAppConfig();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    await assert.rejects(
      () =>
        engine.startLogin("app-one", {
          provider: "google",
          upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
          appRedirectUri: "https://app-one.example/callback",
          spaCodeChallengeMethod: "plain",
          spaCodeChallenge: "a".repeat(43),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_PKCE",
    );

    const spaVerifier = randomBase64Url(32);
    const spaChallenge = computePkceChallengeS256(spaVerifier);
    const start = await engine.startLogin("app-one", {
      provider: "google",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: spaChallenge,
      spaState: "spa-state-1",
    });

    const upstreamUrl = new URL(start.authorizeUrl);
    assert.equal(upstreamUrl.searchParams.get("code_challenge_method"), "S256");
    assert.ok(upstreamUrl.searchParams.get("code_challenge"));

    const upstreamCode = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });
    const callback = await engine.completeCallback("app-one", {
      provider: "google",
      txSecret: start.txSecret,
      callbackParams: new URLSearchParams({ code: upstreamCode, state: start.state }),
    });

    const appCbUrl = new URL(callback.redirectUrl);
    const easyCode = appCbUrl.searchParams.get("code")!;
    assert.equal(appCbUrl.searchParams.get("state"), "spa-state-1");
    assert.equal(appCbUrl.searchParams.get("access_token"), null);
    assert.equal(appCbUrl.hash, "");

    // Wrong verifier fails SEC-001 and burns single-use easy_code (SEC-008)
    await assert.rejects(
      () =>
        engine.exchangeAuthCode("app-one", {
          code: easyCode,
          redirectUri: "https://app-one.example/callback",
          codeVerifier: randomBase64Url(32),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_PKCE",
    );

    // Reusing the same easy_code fails SEC-008
    await assert.rejects(
      () =>
        engine.exchangeAuthCode("app-one", {
          code: easyCode,
          redirectUri: "https://app-one.example/callback",
          codeVerifier: spaVerifier,
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_GRANT",
    );
  });

  it("SEC-002: blocks login CSRF, missing tx cookie, mismatched state, and callback replay", async () => {
    const now = 1_700_000_000;
    const { config } = await createBaseAppConfig();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const spaChallenge = computePkceChallengeS256(randomBase64Url(32));
    const start = await engine.startLogin("app-one", {
      provider: "google",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: spaChallenge,
    });
    const code = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });

    // Missing tx cookie
    await assert.rejects(
      () =>
        engine.completeCallback("app-one", {
          txSecret: undefined,
          callbackParams: new URLSearchParams({ code, state: start.state }),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_TRANSACTION",
    );

    // Wrong state (also consumes transaction so attacker cannot brute-force)
    await assert.rejects(
      () =>
        engine.completeCallback("app-one", {
          txSecret: start.txSecret,
          callbackParams: new URLSearchParams({ code, state: "forged-state" }),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_TRANSACTION",
    );

    // Original callback now fails because transaction was consumed
    await assert.rejects(
      () =>
        engine.completeCallback("app-one", {
          txSecret: start.txSecret,
          callbackParams: new URLSearchParams({ code, state: start.state }),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_TRANSACTION",
    );
  });

  it("SEC-003: enforces exact redirect_uri allowlist and rejects wildcard configs", async () => {
    const { config } = await createBaseAppConfig();
    assert.throws(
      () =>
        new InMemoryAppConfigProvider([
          { ...config, redirectUris: ["https://app-one.example/*"] },
        ]),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_CONFIG",
    );

    const idp = await createMockIdp();
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store: new MemoryStoreAdapter(),
      fetchImpl: idp.fetchImpl,
    });

    await assert.rejects(
      () =>
        engine.startLogin("app-one", {
          provider: "google",
          upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
          appRedirectUri: "https://app-one.example/callback?extra=1",
          spaCodeChallengeMethod: "S256",
          spaCodeChallenge: computePkceChallengeS256(randomBase64Url(32)),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_REDIRECT_URI",
    );
  });

  it("SEC-004: strictly separates Google and Microsoft identities even with identical verified emails", async () => {
    const now = 1_700_000_000;
    const { config } = await createBaseAppConfig();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const loginWith = async (provider: "google" | "microsoft") => {
      const verifier = randomBase64Url(32);
      const start = await engine.startLogin("app-one", {
        provider,
        upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
        appRedirectUri: "https://app-one.example/callback",
        spaCodeChallengeMethod: "S256",
        spaCodeChallenge: computePkceChallengeS256(verifier),
      });
      const code = idp.issueMockCode({ provider, authorizeUrl: start.authorizeUrl });
      const cb = await engine.completeCallback("app-one", {
        provider,
        txSecret: start.txSecret,
        callbackParams: new URLSearchParams({ code, state: start.state }),
      });
      const easyCode = new URL(cb.redirectUrl).searchParams.get("code")!;
      return engine.exchangeAuthCode("app-one", {
        code: easyCode,
        redirectUri: "https://app-one.example/callback",
        codeVerifier: verifier,
      });
    };

    const googleSession = await loginWith("google");
    const msSession = await loginWith("microsoft");

    assert.equal(googleSession.user.email, "ada@acme.com");
    assert.equal(msSession.user.email, "ada@acme.com");
    assert.equal(googleSession.user.subject, "google:google-sub-123");
    assert.equal(msSession.user.subject, "microsoft:ms-sub-456");
    assert.notEqual(googleSession.user.subject, msSession.user.subject);
  });

  it("SEC-005: rejects unverified Google email, disallowed Workspace hd, and alg:none / HS256 tokens", async () => {
    const now = 1_700_000_000;
    const { config } = await createBaseAppConfig();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const attemptGoogle = async (override: Parameters<typeof createMockIdp>[0] extends never ? never : NonNullable<typeof idp.nextIdTokenOverride>) => {
      idp.nextIdTokenOverride = override;
      const start = await engine.startLogin("app-one", {
        provider: "google",
        upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
        appRedirectUri: "https://app-one.example/callback",
        spaCodeChallengeMethod: "S256",
        spaCodeChallenge: computePkceChallengeS256(randomBase64Url(32)),
      });
      const code = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });
      return engine.completeCallback("app-one", {
        txSecret: start.txSecret,
        callbackParams: new URLSearchParams({ code, state: start.state }),
      });
    };

    // Unverified email
    await assert.rejects(
      () => attemptGoogle({ claims: { email_verified: false } }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "ACCESS_DENIED",
    );

    // Disallowed Workspace hd
    await assert.rejects(
      () => attemptGoogle({ claims: { hd: "evil.org" } }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "ACCESS_DENIED",
    );

    // alg: none ID Token
    await assert.rejects(
      () =>
        attemptGoogle({
          rawJwt: createAlgNoneJwt({
            iss: "https://accounts.google.com",
            aud: "google-client-id",
            sub: "attacker",
            email_verified: true,
            hd: "acme.com",
            iat: now,
            exp: now + 300,
          }),
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "PROVIDER_ERROR",
    );

    // HS256 symmetric signature confusion
    const hsJwt = await new SignJWT({
      iss: "https://accounts.google.com",
      aud: "google-client-id",
      sub: "attacker",
      email_verified: true,
      hd: "acme.com",
      iat: now,
      exp: now + 300,
    })
      .setProtectedHeader({ alg: "HS256" })
      .sign(new TextEncoder().encode("symmetric-confusion-secret"));
    await assert.rejects(
      () => attemptGoogle({ rawJwt: hsJwt }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "PROVIDER_ERROR",
    );
  });

  it("SEC-006: enforces Microsoft tenantPolicy, iss/tid consistency, and nOAuth xms_edov checks", async () => {
    const now = 1_700_000_000;
    const allowedTenant = "11111111-1111-1111-1111-111111111111";
    const rogueTenant = "22222222-2222-2222-2222-222222222222";
    const { config: base } = await createBaseAppConfig();
    const multiAllowCfg = {
      ...base,
      providers: {
        microsoft: {
          clientId: "ms-client-id",
          clientSecret: "ms-client-secret",
          tenantPolicy: {
            mode: "multi-tenant-allowlist" as const,
            allowedTenantIds: [allowedTenant],
          },
          requireVerifiedEmail: true,
        },
      },
    };

    const idp = await createMockIdp({ tenantId: allowedTenant, nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([multiAllowCfg]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const attemptMs = async (claims: Record<string, unknown>) => {
      idp.nextIdTokenOverride = { claims };
      const start = await engine.startLogin("app-one", {
        provider: "microsoft",
        upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
        appRedirectUri: "https://app-one.example/callback",
        spaCodeChallengeMethod: "S256",
        spaCodeChallenge: computePkceChallengeS256(randomBase64Url(32)),
      });
      const code = idp.issueMockCode({ provider: "microsoft", authorizeUrl: start.authorizeUrl });
      return engine.completeCallback("app-one", {
        txSecret: start.txSecret,
        callbackParams: new URLSearchParams({ code, state: start.state }),
      });
    };

    // Disallowed tenant
    await assert.rejects(
      () =>
        attemptMs({
          tid: rogueTenant,
          iss: `https://login.microsoftonline.com/${rogueTenant}/v2.0`,
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "ACCESS_DENIED",
    );

    // Mismatched iss vs tid
    await assert.rejects(
      () =>
        attemptMs({
          tid: allowedTenant,
          iss: `https://login.microsoftonline.com/${rogueTenant}/v2.0`,
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "PROVIDER_ERROR",
    );

    // nOAuth: xms_edov false rejected under default policy
    await assert.rejects(
      () =>
        attemptMs({
          xms_edov: false,
          email: "ceo@victim-corp.com",
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "ACCESS_DENIED",
    );

    // With omit_email policy, unverified email is stripped while preserving safe microsoft:sub identity
    const omitCfg = {
      ...multiAllowCfg,
      appId: "app-omit",
      providers: {
        microsoft: {
          ...multiAllowCfg.providers.microsoft,
          unverifiedEmailPolicy: "omit_email" as const,
        },
      },
    };
    const omitEngine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([omitCfg]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });
    idp.nextIdTokenOverride = { claims: { xms_edov: false, email: "spoof@victim.com" } };
    const verifier = randomBase64Url(32);
    const s = await omitEngine.startLogin("app-omit", {
      provider: "microsoft",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: computePkceChallengeS256(verifier),
    });
    const c = idp.issueMockCode({ provider: "microsoft", authorizeUrl: s.authorizeUrl });
    const cb = await omitEngine.completeCallback("app-omit", {
      txSecret: s.txSecret,
      callbackParams: new URLSearchParams({ code: c, state: s.state }),
    });
    const easyCode = new URL(cb.redirectUrl).searchParams.get("code")!;
    const tok = await omitEngine.exchangeAuthCode("app-omit", {
      code: easyCode,
      redirectUri: "https://app-one.example/callback",
      codeVerifier: verifier,
    });
    assert.equal(tok.user.subject, "microsoft:ms-sub-456");
    assert.equal(tok.user.email, undefined);
  });

  it("SEC-008: expires single-use easy_code after 60 seconds", async () => {
    let now = 1_700_000_000;
    const { config } = await createBaseAppConfig();
    const idp = await createMockIdp({ nowSeconds: () => now });
    const store = new MemoryStoreAdapter(() => now);
    const engine = new EasyAuthEngine({
      appConfigProvider: new InMemoryAppConfigProvider([config]),
      store,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const verifier = randomBase64Url(32);
    const start = await engine.startLogin("app-one", {
      provider: "google",
      upstreamRedirectUri: "https://auth.app-one.example/auth/callback",
      appRedirectUri: "https://app-one.example/callback",
      spaCodeChallengeMethod: "S256",
      spaCodeChallenge: computePkceChallengeS256(verifier),
    });
    const code = idp.issueMockCode({ provider: "google", authorizeUrl: start.authorizeUrl });
    const cb = await engine.completeCallback("app-one", {
      txSecret: start.txSecret,
      callbackParams: new URLSearchParams({ code, state: start.state }),
    });
    const easyCode = new URL(cb.redirectUrl).searchParams.get("code")!;

    now += 61;
    await assert.rejects(
      () =>
        engine.exchangeAuthCode("app-one", {
          code: easyCode,
          redirectUri: "https://app-one.example/callback",
          codeVerifier: verifier,
        }),
      (err: unknown) => err instanceof EasyAuthError && err.code === "INVALID_GRANT",
    );
  });
});
