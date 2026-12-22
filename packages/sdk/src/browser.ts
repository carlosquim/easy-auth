import { EasyAuthSdkError } from "./errors.js";
import type { FetchLike, OidcProvider, PublicUserSummary, TokenResponse } from "./types.js";

export type { OidcProvider, PublicUserSummary, TokenResponse };

export interface TransientStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface WebLocksLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

export interface BrowserCryptoLike {
  getRandomValues<T extends ArrayBufferView>(array: T): T;
  readonly subtle: {
    digest(algorithm: string, data: ArrayBufferView | ArrayBuffer): Promise<ArrayBuffer>;
  };
}

export interface EasyAuthBrowserClientOptions {
  /** Base URL of the `@easy-auth/service` instance (e.g., `https://auth.example.com`) */
  readonly authBaseUrl: string;
  /** Optional `appId` when connecting to a multi-app registry service (`/apps/:appId/...`) */
  readonly appId?: string | undefined;
  /** Registered exact redirect URI for this SPA callback route */
  readonly redirectUri: string;
  /** Optional refresh leeway in ms before access token expiration (default 30_000) */
  readonly refreshLeewayMs?: number | undefined;
  readonly fetchImpl?: FetchLike | undefined;
  /** Transient storage ONLY for OAuth `state` + `code_verifier` during login redirect (never stores tokens) */
  readonly transientStorage?: TransientStorageLike | undefined;
  readonly locks?: WebLocksLike | undefined;
  readonly crypto?: BrowserCryptoLike | undefined;
  readonly navigate?: ((url: string) => void) | undefined;
  readonly nowMs?: (() => number) | undefined;
}

export interface StartLoginOptions {
  readonly navigate?: boolean | undefined;
}

export interface EasyAuthBrowserClient {
  startLogin(provider?: OidcProvider, options?: StartLoginOptions): Promise<{ readonly url: string }>;
  handleCallback(callbackUrlOrParams: string | URL | URLSearchParams): Promise<TokenResponse>;
  refresh(): Promise<TokenResponse>;
  getAccessToken(): Promise<string>;
  getUser(): PublicUserSummary | null;
  fetchWithAuth(input: string | URL | Request, init?: RequestInit): Promise<Response>;
  logout(): Promise<void>;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function createMemoryTransientStorage(): TransientStorageLike {
  const map = new Map<string, string>();
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => {
      map.set(key, value);
    },
    removeItem: (key) => {
      map.delete(key);
    },
  };
}

function getDefaultTransientStorage(): TransientStorageLike {
  const g = globalThis as { sessionStorage?: TransientStorageLike };
  if (g.sessionStorage !== undefined) {
    return g.sessionStorage;
  }
  return createMemoryTransientStorage();
}

function getDefaultLocks(): WebLocksLike | undefined {
  const g = globalThis as { navigator?: { locks?: WebLocksLike } };
  return g.navigator?.locks;
}

function getDefaultNavigate(): ((url: string) => void) | undefined {
  const g = globalThis as { location?: { assign?: (url: string) => void } };
  const assign = g.location?.assign;
  if (typeof assign === "function") {
    return (url: string) => g.location!.assign!(url);
  }
  return undefined;
}

function getDefaultCrypto(provided?: BrowserCryptoLike): BrowserCryptoLike {
  if (provided !== undefined) {
    return provided;
  }
  const g = globalThis as { crypto?: BrowserCryptoLike };
  if (g.crypto === undefined || g.crypto.subtle === undefined) {
    throw new EasyAuthSdkError({
      code: "PKCE_ERROR",
      httpStatus: 500,
      publicMessage: "Web Crypto API is unavailable in this environment.",
    });
  }
  return g.crypto;
}

/**
 * Pure Web Standard SPA authentication client (zero Node imports).
 * - Access JWTs live strictly in closure memory (never `localStorage` / `sessionStorage`).
 * - Uses PKCE `S256` on login (`SEC-001`), CSRF headers on refresh/logout (`SEC-014`),
 *   and single-flight + Web Locks (`navigator.locks`) to prevent multi-tab refresh races (`SEC-013`).
 */
export function createEasyAuthClient(options: EasyAuthBrowserClientOptions): EasyAuthBrowserClient {
  const baseUrl = options.authBaseUrl.replace(/\/+$/g, "");
  const routePrefix = options.appId !== undefined ? `/apps/${encodeURIComponent(options.appId)}` : "";
  const txStorageKey = `easy-auth:tx:${options.appId ?? "default"}`;
  const refreshLockName = `easy-auth:refresh:${baseUrl}${routePrefix}`;
  const refreshLeewayMs = options.refreshLeewayMs ?? 30_000;
  const fetchFn: FetchLike = options.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const transientStorage = options.transientStorage ?? getDefaultTransientStorage();
  const locks = options.locks ?? getDefaultLocks();
  const navigateFn = options.navigate ?? getDefaultNavigate();
  const nowMs = options.nowMs ?? (() => Date.now());

  // Closure-only in-memory session state (XSS cannot read via storage APIs)
  let accessToken: string | null = null;
  let expiresAtMs = 0;
  let currentUser: PublicUserSummary | null = null;
  let inFlightRefresh: Promise<TokenResponse> | null = null;

  const endpoint = (path: string): string => `${baseUrl}${routePrefix}${path}`;

  const clearSession = (): void => {
    accessToken = null;
    expiresAtMs = 0;
    currentUser = null;
  };

  const applyTokenResponse = (data: TokenResponse): TokenResponse => {
    accessToken = data.accessToken;
    expiresAtMs = nowMs() + data.expiresIn * 1000;
    currentUser = data.user;
    return data;
  };

  const startLogin = async (
    provider?: OidcProvider,
    loginOptions: StartLoginOptions = {},
  ): Promise<{ readonly url: string }> => {
    const webCrypto = getDefaultCrypto(options.crypto);
    const verifierBytes = new Uint8Array(32);
    const stateBytes = new Uint8Array(32);
    webCrypto.getRandomValues(verifierBytes);
    webCrypto.getRandomValues(stateBytes);

    const codeVerifier = bytesToBase64Url(verifierBytes);
    const state = bytesToBase64Url(stateBytes);
    const digest = await webCrypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
    const codeChallenge = bytesToBase64Url(new Uint8Array(digest));

    transientStorage.setItem(
      txStorageKey,
      JSON.stringify({
        state,
        codeVerifier,
        redirectUri: options.redirectUri,
      }),
    );

    const loginUrl = new URL(endpoint("/auth/login"));
    if (provider !== undefined) {
      loginUrl.searchParams.set("provider", provider);
    }
    loginUrl.searchParams.set("redirect_uri", options.redirectUri);
    loginUrl.searchParams.set("code_challenge", codeChallenge);
    loginUrl.searchParams.set("code_challenge_method", "S256");
    loginUrl.searchParams.set("state", state);

    const finalUrl = loginUrl.href;
    if (loginOptions.navigate === true && navigateFn !== undefined) {
      navigateFn(finalUrl);
    }
    return { url: finalUrl };
  };

  const handleCallback = async (
    callbackUrlOrParams: string | URL | URLSearchParams,
  ): Promise<TokenResponse> => {
    let params: URLSearchParams;
    if (callbackUrlOrParams instanceof URLSearchParams) {
      params = callbackUrlOrParams;
    } else if (callbackUrlOrParams instanceof URL) {
      params = callbackUrlOrParams.searchParams;
    } else {
      params = new URL(callbackUrlOrParams, "https://placeholder.invalid").searchParams;
    }

    const rawTx = transientStorage.getItem(txStorageKey);
    transientStorage.removeItem(txStorageKey);

    const errorParam = params.get("error");
    if (errorParam !== null) {
      throw new EasyAuthSdkError({
        code: "AUTH_REQUEST_FAILED",
        httpStatus: 400,
        publicMessage: `Authentication failed (${errorParam}).`,
      });
    }

    if (rawTx === null) {
      throw new EasyAuthSdkError({
        code: "CSRF_STATE_MISMATCH",
        httpStatus: 400,
        publicMessage: "Missing pending authentication transaction.",
      });
    }

    let tx: { state: string; codeVerifier: string; redirectUri: string };
    try {
      tx = JSON.parse(rawTx) as { state: string; codeVerifier: string; redirectUri: string };
    } catch (cause) {
      throw new EasyAuthSdkError({
        code: "CSRF_STATE_MISMATCH",
        httpStatus: 400,
        publicMessage: "Corrupted authentication transaction.",
        cause,
      });
    }

    const returnedState = params.get("state");
    const code = params.get("code");
    if (returnedState === null || returnedState !== tx.state) {
      throw new EasyAuthSdkError({
        code: "CSRF_STATE_MISMATCH",
        httpStatus: 400,
        publicMessage: "OAuth state mismatch.",
      });
    }
    if (code === null || code.length === 0) {
      throw new EasyAuthSdkError({
        code: "AUTH_REQUEST_FAILED",
        httpStatus: 400,
        publicMessage: "Missing authorization code in callback.",
      });
    }

    const response = await fetchFn(endpoint("/auth/token"), {
      method: "POST",
      credentials: "include",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
      },
      body: JSON.stringify({
        code,
        code_verifier: tx.codeVerifier,
        redirect_uri: tx.redirectUri,
      }),
    });

    if (!response.ok) {
      clearSession();
      throw new EasyAuthSdkError({
        code: "AUTH_REQUEST_FAILED",
        httpStatus: response.status,
        publicMessage: "Failed to exchange authorization code for session.",
      });
    }

    const data = (await response.json()) as TokenResponse;
    return applyTokenResponse(data);
  };

  const executeRefreshNetworkCall = async (): Promise<TokenResponse> => {
    const response = await fetchFn(endpoint("/auth/refresh"), {
      method: "POST",
      credentials: "include",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
      },
      body: "{}",
    });

    if (!response.ok) {
      clearSession();
      throw new EasyAuthSdkError({
        code: "AUTH_REQUEST_FAILED",
        httpStatus: response.status,
        publicMessage: "Session refresh failed.",
      });
    }

    const data = (await response.json()) as TokenResponse;
    return applyTokenResponse(data);
  };

  const refresh = async (): Promise<TokenResponse> => {
    if (inFlightRefresh !== null) {
      return inFlightRefresh;
    }

    const runner = async (): Promise<TokenResponse> => {
      if (locks !== undefined) {
        return locks.request(refreshLockName, executeRefreshNetworkCall);
      }
      return executeRefreshNetworkCall();
    };

    const promise = runner().finally(() => {
      inFlightRefresh = null;
    });
    inFlightRefresh = promise;
    return promise;
  };

  const getAccessToken = async (): Promise<string> => {
    if (accessToken !== null && expiresAtMs - nowMs() > refreshLeewayMs) {
      return accessToken;
    }
    const refreshed = await refresh();
    return refreshed.accessToken;
  };

  const fetchWithAuth = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const token = await getAccessToken();
    const firstHeaders = new Headers(init?.headers);
    firstHeaders.set("authorization", `Bearer ${token}`);

    const firstRes = await fetchFn(input, {
      ...init,
      headers: firstHeaders,
    });

    if (firstRes.status !== 401) {
      return firstRes;
    }

    const refreshed = await refresh();
    const retryHeaders = new Headers(init?.headers);
    retryHeaders.set("authorization", `Bearer ${refreshed.accessToken}`);
    return fetchFn(input, {
      ...init,
      headers: retryHeaders,
    });
  };

  const logout = async (): Promise<void> => {
    clearSession();
    await fetchFn(endpoint("/auth/logout"), {
      method: "POST",
      credentials: "include",
      headers: {
        "content-type": "application/json",
        "x-easyauth-csrf": "1",
      },
      body: "{}",
    });
  };

  return {
    startLogin,
    handleCallback,
    refresh,
    getAccessToken,
    getUser: () => currentUser,
    fetchWithAuth,
    logout,
  };
}
