import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { createEasyAuthClient, type BrowserCryptoLike, type TransientStorageLike } from "../../src/browser.js";
import { EasyAuthSdkError } from "../../src/errors.js";

function createMemoryStorage(): TransientStorageLike & { dump(): Record<string, string> } {
  const map = new Map<string, string>();
  return {
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => {
      map.set(k, v);
    },
    removeItem: (k) => {
      map.delete(k);
    },
    dump: () => Object.fromEntries(map.entries()),
  };
}

describe("Security: SPA Browser Client, PKCE, Memory-Only Tokens, and Single-Flight Refresh", () => {
  it("contains zero node:* imports in built browser bundle", () => {
    const built = readFileSync(new URL("../../../dist/browser.js", import.meta.url), "utf8");
    assert.equal(built.includes("node:"), false);
  });

  it("handles PKCE S256 login, state CSRF check, memory-only token storage, and fetchWithAuth retry", async () => {
    let now = 1_700_000_000_000;
    const storage = createMemoryStorage();
    const calls: { url: string; init?: RequestInit | undefined }[] = [];

    let refreshCount = 0;
    let apiCalls = 0;

    const client = createEasyAuthClient({
      authBaseUrl: "https://auth.app.example",
      redirectUri: "https://app.example/cb",
      transientStorage: storage,
      crypto: webcrypto as unknown as BrowserCryptoLike,
      nowMs: () => now,
      fetchImpl: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        calls.push({ url, init });

        if (url === "https://auth.app.example/auth/token") {
          const body = JSON.parse(String(init?.body)) as {
            code: string;
            code_verifier: string;
            redirect_uri: string;
          };
          assert.equal(body.code, "easy-code-1");
          assert.equal(body.redirect_uri, "https://app.example/cb");
          assert.equal(init?.credentials, "include");
          assert.equal(new Headers(init?.headers).get("x-easyauth-csrf"), "1");
          return Response.json({
            accessToken: "jwt-1",
            tokenType: "Bearer",
            expiresIn: 600,
            user: {
              subject: "google:sub-1",
              provider: "google",
              providerSub: "sub-1",
            },
          });
        }

        if (url === "https://auth.app.example/auth/refresh") {
          refreshCount += 1;
          await new Promise((r) => setTimeout(r, 20));
          return Response.json({
            accessToken: `jwt-refreshed-${refreshCount}`,
            tokenType: "Bearer",
            expiresIn: 600,
            user: {
              subject: "google:sub-1",
              provider: "google",
              providerSub: "sub-1",
            },
          });
        }

        if (url === "https://auth.app.example/auth/logout") {
          assert.equal(new Headers(init?.headers).get("x-easyauth-csrf"), "1");
          return new Response(null, { status: 204 });
        }

        if (url === "https://api.app.example/data") {
          apiCalls += 1;
          const authHeader = new Headers(init?.headers).get("authorization");
          if (apiCalls === 1) {
            assert.equal(authHeader, "Bearer jwt-1");
            return new Response(null, { status: 401 });
          }
          assert.equal(authHeader, "Bearer jwt-refreshed-1");
          return Response.json({ ok: true });
        }

        throw new Error(`Unexpected URL: ${url}`);
      },
    });

    const { url } = await client.startLogin("google");
    const parsedLogin = new URL(url);
    assert.equal(parsedLogin.searchParams.get("provider"), "google");
    assert.equal(parsedLogin.searchParams.get("code_challenge_method"), "S256");
    const state = parsedLogin.searchParams.get("state")!;
    const challenge = parsedLogin.searchParams.get("code_challenge")!;

    // Verify transientStorage contains state + verifier before callback, and verifier matches S256 challenge
    const rawTx = Object.values(storage.dump())[0]!;
    const parsedTx = JSON.parse(rawTx) as { codeVerifier: string };
    assert.equal(createHash("sha256").update(parsedTx.codeVerifier).digest("base64url"), challenge);

    // Mismatched state rejects CSRF_STATE_MISMATCH
    await assert.rejects(
      () => client.handleCallback(`https://app.example/cb?code=x&state=wrong`),
      (err: unknown) => err instanceof EasyAuthSdkError && err.code === "CSRF_STATE_MISMATCH",
    );

    // Re-start login and complete valid callback
    const { url: url2 } = await client.startLogin("google");
    const state2 = new URL(url2).searchParams.get("state")!;
    const tokenRes = await client.handleCallback(`https://app.example/cb?code=easy-code-1&state=${state2}`);
    assert.equal(tokenRes.accessToken, "jwt-1");
    assert.equal(client.getUser()?.subject, "google:sub-1");

    // Transient storage must be cleared and never store tokens
    assert.deepEqual(storage.dump(), {});
    assert.equal(JSON.stringify(storage.dump()).includes("jwt-1"), false);
    assert.notEqual(state, state2);

    // fetchWithAuth retries once on 401 via refresh()
    const apiRes = await client.fetchWithAuth("https://api.app.example/data");
    assert.equal(apiRes.status, 200);
    assert.equal(apiCalls, 2);
    assert.equal(refreshCount, 1);

    // Single-flight deduplication: 5 parallel refresh() calls produce 1 network POST /auth/refresh
    const parallel = await Promise.all([
      client.refresh(),
      client.refresh(),
      client.refresh(),
      client.refresh(),
      client.refresh(),
    ]);
    assert.equal(refreshCount, 2);
    assert.ok(parallel.every((r) => r.accessToken === "jwt-refreshed-2"));

    // Logout clears in-memory state and calls /auth/logout
    await client.logout();
    assert.equal(client.getUser(), null);
  });

  it("coordinates cross-tab refresh via navigator.locks", async () => {
    const storage = createMemoryStorage();
    let lockCalls = 0;
    let activeLock = false;

    const client = createEasyAuthClient({
      authBaseUrl: "https://auth.app.example",
      redirectUri: "https://app.example/cb",
      transientStorage: storage,
      crypto: webcrypto as unknown as BrowserCryptoLike,
      locks: {
        async request(_name, fn) {
          lockCalls += 1;
          assert.equal(activeLock, false);
          activeLock = true;
          try {
            return await fn();
          } finally {
            activeLock = false;
          }
        },
      },
      fetchImpl: async () =>
        Response.json({
          accessToken: "jwt-locked",
          tokenType: "Bearer",
          expiresIn: 600,
          user: { subject: "microsoft:ms-1", provider: "microsoft", providerSub: "ms-1" },
        }),
    });

    const res = await client.refresh();
    assert.equal(res.accessToken, "jwt-locked");
    assert.equal(lockCalls, 1);
  });
});
