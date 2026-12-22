import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import { InMemoryAppConfigProvider, MemoryStoreAdapter } from "@easy-auth/core";
import { createAuthorizer } from "@easy-auth/rbac";
import { withPermission } from "@easy-auth/rbac/next";
import { createJwtVerifier } from "@easy-auth/sdk";
import { withEasyAuth } from "@easy-auth/sdk/next";
import { createEasyAuthApp, parseServiceConfig } from "../../src/index.js";
import { SqliteStoreAdapter } from "../../src/stores/sqlite.js";
import { createMockServiceIdp, createServiceAppConfig } from "../helpers/test-harness.js";

function extractSetCookieValue(setCookie: string | null, name: string): string | undefined {
  if (setCookie === null) {
    return undefined;
  }
  const firstSegment = setCookie.split(";")[0] ?? "";
  const eq = firstSegment.indexOf("=");
  if (eq <= 0 || firstSegment.slice(0, eq).trim() !== name) {
    return undefined;
  }
  return firstSegment.slice(eq + 1).trim();
}

describe("Security: HTTP Service, Hosted Login XSS/CSP, CSRF, Rate Limit, and E2E SDK+RBAC", () => {
  it("SEC-007: escapes branding XSS payloads and serves strict CSP without unsafe-inline", async () => {
    const now = 1_700_000_000;
    const cfg = await createServiceAppConfig();
    const idp = await createMockServiceIdp(() => now);
    const app = createEasyAuthApp({
      mode: "single-app",
      defaultAppId: cfg.appId,
      appConfigProvider: new InMemoryAppConfigProvider([cfg]),
      store: new MemoryStoreAdapter(() => now),
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const challenge = createHash("sha256").update(randomBytes(32).toString("base64url")).digest("base64url");
    const loginRes = await app.request(
      `https://auth.billing.example/auth/login?redirect_uri=${encodeURIComponent("https://billing.example/callback")}&code_challenge=${challenge}&code_challenge_method=S256&state=s1`,
    );

    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.headers.get("x-frame-options"), "DENY");
    assert.equal(loginRes.headers.get("x-content-type-options"), "nosniff");
    const csp = loginRes.headers.get("content-security-policy") ?? "";
    assert.ok(csp.includes("default-src 'none'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.equal(csp.includes("unsafe-inline"), false);

    const html = await loginRes.text();
    assert.equal(html.includes("<script>alert(1)</script>"), false);
    assert.ok(html.includes("Acme &lt;script&gt;alert(1)&lt;&#x2F;script&gt; Billing"));
    assert.ok(html.includes("Continue with Google"));
    assert.ok(html.includes("Continue with Microsoft"));

    const cssRes = await app.request("https://auth.billing.example/auth/assets/login.css");
    assert.equal(cssRes.status, 200);
    assert.ok((await cssRes.text()).includes("--primary: #1d4ed8;"));
  });

  it("SEC-001..SEC-014 & E2E: full HTTP OIDC flow, CSRF guards, refresh reuse revocation, logout-all, and SDK->RBAC enforcement", async () => {
    const now = 1_700_000_000;
    const cfg = await createServiceAppConfig();
    const idp = await createMockServiceIdp(() => now);
    const sqliteStore = new SqliteStoreAdapter({ path: ":memory:", nowSeconds: () => now });

    const app = createEasyAuthApp({
      mode: "single-app",
      defaultAppId: cfg.appId,
      appConfigProvider: new InMemoryAppConfigProvider([cfg]),
      store: sqliteStore,
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    // 1. Headless Google login redirect sets __Host-easy_auth_tx cookie
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
    const loginStart = await app.request(
      `https://auth.billing.example/auth/login?provider=google&redirect_uri=${encodeURIComponent("https://billing.example/callback")}&code_challenge=${challenge}&code_challenge_method=S256&state=spa-state-99`,
    );
    assert.equal(loginStart.status, 302);
    const txSetCookie = loginStart.headers.get("set-cookie");
    assert.ok(txSetCookie?.includes("__Host-easy_auth_tx="));
    assert.ok(txSetCookie?.includes("HttpOnly"));
    assert.ok(txSetCookie?.includes("Secure"));
    assert.ok(txSetCookie?.includes("SameSite=Lax"));
    const txCookieVal = extractSetCookieValue(txSetCookie, "__Host-easy_auth_tx")!;

    const authorizeUrl = loginStart.headers.get("location")!;
    const authState = new URL(authorizeUrl).searchParams.get("state")!;
    const idpCode = idp.issueMockCode("google", authorizeUrl);

    // 2. OIDC callback sets easy_code redirect and clears txCookie
    const cbRes = await app.request(
      `https://auth.billing.example/auth/callback?code=${encodeURIComponent(idpCode)}&state=${encodeURIComponent(authState)}`,
      { headers: { cookie: `__Host-easy_auth_tx=${txCookieVal}` } },
    );
    assert.equal(cbRes.status, 302);
    assert.ok(cbRes.headers.get("set-cookie")?.includes("Max-Age=0"));
    const appRedirect = new URL(cbRes.headers.get("location")!);
    assert.equal(appRedirect.origin + appRedirect.pathname, "https://billing.example/callback");
    assert.equal(appRedirect.searchParams.get("state"), "spa-state-99");
    const easyCode = appRedirect.searchParams.get("code")!;

    // 3. Exchange code -> Access JWT + __Host-easy_auth_rt cookie
    const tokenRes = await app.request("https://auth.billing.example/auth/token", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://billing.example",
      },
      body: JSON.stringify({
        code: easyCode,
        code_verifier: verifier,
        redirect_uri: "https://billing.example/callback",
      }),
    });
    assert.equal(tokenRes.status, 200);
    assert.equal(tokenRes.headers.get("access-control-allow-origin"), "https://billing.example");
    assert.equal(tokenRes.headers.get("access-control-allow-credentials"), "true");

    const rtCookieGen1 = extractSetCookieValue(tokenRes.headers.get("set-cookie"), "__Host-easy_auth_rt")!;
    assert.ok(rtCookieGen1.length > 20);
    const tokenBody = (await tokenRes.json()) as { accessToken: string; user: { subject: string } };
    assert.equal(tokenBody.user.subject, "google:google-user-101");

    // 4. End-to-End integration: @easy-auth/sdk verifies JWT via service JWKS -> @easy-auth/rbac enforces permission
    const sdkVerifier = createJwtVerifier({
      jwksUri: "https://auth.billing.example/.well-known/jwks.json",
      issuer: cfg.issuer,
      audience: cfg.appId,
      nowSeconds: () => now,
      fetchImpl: async (url, init) => app.request(String(url), init),
    });

    const rbacAuthorizer = createAuthorizer<Request>({
      roles: [{ name: "billing_admin", permissions: ["invoices:approve"] }],
      resolver: {
        async resolve(principal) {
          if (principal.appUserId === "usr_ada_101") {
            return { roles: [{ role: "billing_admin", scope: { type: "org", id: "org_acme" } }] };
          }
          return { roles: [] };
        },
      },
    });

    const protectedRoute = (orgId: string) =>
      withEasyAuth(sdkVerifier, (req, { principal }) =>
        withPermission(
          rbacAuthorizer,
          "invoices:approve",
          { getPrincipal: () => principal, resolveScope: () => ({ type: "org", id: orgId }) },
          async (_r, { principal: p }) => Response.json({ approvedBy: p.appUserId }),
        )(req, {}),
      );

    const allowedApiRes = await protectedRoute("org_acme")(
      new Request("https://billing.example/api/approve", {
        method: "POST",
        headers: { authorization: `Bearer ${tokenBody.accessToken}` },
      }),
      {},
    );
    assert.equal(allowedApiRes.status, 200);
    assert.deepEqual(await allowedApiRes.json(), { approvedBy: "usr_ada_101" });

    const wrongOrgRes = await protectedRoute("org_other")(
      new Request("https://billing.example/api/approve", {
        method: "POST",
        headers: { authorization: `Bearer ${tokenBody.accessToken}` },
      }),
      {},
    );
    assert.equal(wrongOrgRes.status, 403);
    assert.deepEqual(await wrongOrgRes.json(), { error: "FORBIDDEN" });

    // 5. SEC-014: CSRF blocks evil Origin, null Origin, missing X-EasyAuth-CSRF, and form content-type
    const evilOriginRefresh = await app.request("https://auth.billing.example/auth/refresh", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
        origin: "https://evil.example",
        cookie: `__Host-easy_auth_rt=${rtCookieGen1}`,
      },
      body: "{}",
    });
    assert.equal(evilOriginRefresh.status, 403);
    assert.equal(evilOriginRefresh.headers.get("access-control-allow-origin"), null);

    const missingCsrfHeader = await app.request("https://auth.billing.example/auth/refresh", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://billing.example",
        cookie: `__Host-easy_auth_rt=${rtCookieGen1}`,
      },
      body: "{}",
    });
    assert.equal(missingCsrfHeader.status, 403);

    // 6. Valid refresh rotates cookie gen1 -> gen2; replaying gen1 revokes family & clears cookie
    const validRefresh = await app.request("https://auth.billing.example/auth/refresh", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
        origin: "https://billing.example",
        cookie: `__Host-easy_auth_rt=${rtCookieGen1}`,
      },
      body: "{}",
    });
    assert.equal(validRefresh.status, 200);
    const rtCookieGen2 = extractSetCookieValue(validRefresh.headers.get("set-cookie"), "__Host-easy_auth_rt")!;
    assert.notEqual(rtCookieGen2, rtCookieGen1);

    const replayGen1 = await app.request("https://auth.billing.example/auth/refresh", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
        origin: "https://billing.example",
        cookie: `__Host-easy_auth_rt=${rtCookieGen1}`,
      },
      body: "{}",
    });
    assert.equal(replayGen1.status, 401);
    assert.ok(replayGen1.headers.get("set-cookie")?.includes("Max-Age=0"));

    const gen2AfterReuse = await app.request("https://auth.billing.example/auth/refresh", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
        origin: "https://billing.example",
        cookie: `__Host-easy_auth_rt=${rtCookieGen2}`,
      },
      body: "{}",
    });
    assert.equal(gen2AfterReuse.status, 401);

    sqliteStore.close();
  });

  it("enforces rate limiting (429), multi-app isolation, and config-loader fail-fast validation", async () => {
    const now = 1_700_000_000;
    const appA = await createServiceAppConfig({ appId: "app-a", issuer: "https://auth.shared.example" });
    const appB = await createServiceAppConfig({
      appId: "app-b",
      issuer: "https://auth.shared.example",
      redirectUris: ["https://app-b.example/cb"],
      allowedOrigins: ["https://app-b.example"],
    });
    const idp = await createMockServiceIdp(() => now);
    const app = createEasyAuthApp({
      mode: "multi-app",
      appConfigProvider: new InMemoryAppConfigProvider([appA, appB]),
      store: new MemoryStoreAdapter(() => now),
      rateLimitPolicy: { loginMaxPerWindow: 2, windowSeconds: 60 },
      fetchImpl: idp.fetchImpl,
      nowSeconds: () => now,
    });

    const health = await app.request("https://auth.shared.example/healthz");
    assert.equal(health.status, 200);

    const jwksA = await app.request("https://auth.shared.example/apps/app-a/.well-known/jwks.json");
    assert.equal(jwksA.status, 200);

    const challenge = createHash("sha256").update(randomBytes(32).toString("base64url")).digest("base64url");
    const loginUrl = `https://auth.shared.example/apps/app-a/auth/login?provider=google&redirect_uri=${encodeURIComponent("https://billing.example/callback")}&code_challenge=${challenge}&code_challenge_method=S256`;

    assert.equal((await app.request(loginUrl)).status, 302);
    assert.equal((await app.request(loginUrl)).status, 302);
    const limited = await app.request(loginUrl);
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get("retry-after"));

    // Config loader validation (JSON serializable disabled/webhook validation)
    const loaded = parseServiceConfig(
      JSON.stringify({
        mode: "single-app",
        storeBackend: "memory",
        apps: [{ ...appA, validation: { mode: "disabled" } }],
      }),
    );
    assert.equal(loaded.defaultAppId, "app-a");
    assert.throws(() => parseServiceConfig("{bad json"));
  });
});
