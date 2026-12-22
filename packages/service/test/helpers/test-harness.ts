import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { exportJWK, SignJWT, type JWK } from "jose";
import type { AppConfig, FetchLike, OidcProvider } from "@easy-auth/core";

export interface GeneratedKeyPair {
  readonly privatePem: string;
  readonly publicPem: string;
  readonly privateKey: KeyObject;
  readonly publicJwk: JWK;
}

export async function generateEd25519Key(kid: string): Promise<GeneratedKeyPair> {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const jwk = await exportJWK(publicKey);
  return {
    privatePem,
    publicPem,
    privateKey,
    publicJwk: { ...jwk, kid, alg: "EdDSA", use: "sig" },
  };
}

export async function generateRsaKey(kid: string): Promise<GeneratedKeyPair> {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const jwk = await exportJWK(publicKey);
  return {
    privatePem,
    publicPem,
    privateKey,
    publicJwk: { ...jwk, kid, alg: "RS256", use: "sig" },
  };
}

export async function createMockServiceIdp(nowSeconds: () => number) {
  const rsa = await generateRsaKey("idp-rsa-1");
  const issuedCodes = new Map<
    string,
    { provider: OidcProvider; nonce: string; codeChallenge: string; redirectUri: string; clientId: string }
  >();
  let seq = 0;

  const issueMockCode = (provider: OidcProvider, authorizeUrl: string): string => {
    const parsed = new URL(authorizeUrl);
    seq += 1;
    const code = `idp-code-${provider}-${seq}`;
    issuedCodes.set(code, {
      provider,
      nonce: parsed.searchParams.get("nonce") ?? "",
      codeChallenge: parsed.searchParams.get("code_challenge") ?? "",
      redirectUri: parsed.searchParams.get("redirect_uri") ?? "",
      clientId: parsed.searchParams.get("client_id") ?? "",
    });
    return code;
  };

  const fetchImpl: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;

    if (url === "https://accounts.google.com/.well-known/openid-configuration") {
      return Response.json({
        issuer: "https://accounts.google.com",
        authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
        token_endpoint: "https://oauth2.googleapis.com/token",
        jwks_uri: "https://www.googleapis.com/oauth2/v3/certs",
      });
    }

    if (url === "https://www.googleapis.com/oauth2/v3/certs") {
      return Response.json({ keys: [rsa.publicJwk] });
    }

    if (url === "https://oauth2.googleapis.com/token") {
      const params = new URLSearchParams(String(init?.body ?? ""));
      const code = params.get("code") ?? "";
      const verifier = params.get("code_verifier") ?? "";
      const record = issuedCodes.get(code);
      if (record === undefined) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }
      issuedCodes.delete(code);
      const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
      if (challenge !== record.codeChallenge) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }

      const now = nowSeconds();
      const idToken = await new SignJWT({
        iss: "https://accounts.google.com",
        aud: record.clientId,
        sub: "google-user-101",
        email: "ada@acme.com",
        email_verified: true,
        hd: "acme.com",
        name: "Ada Lovelace",
        nonce: record.nonce,
        iat: now,
        exp: now + 300,
      })
        .setProtectedHeader({ alg: "RS256", kid: rsa.publicJwk.kid! })
        .sign(rsa.privateKey);

      return Response.json({
        access_token: "upstream-at",
        token_type: "Bearer",
        expires_in: 3600,
        id_token: idToken,
      });
    }

    throw new Error(`Unexpected IdP fetch URL: ${url}`);
  };

  return { fetchImpl, issueMockCode };
}

export async function createServiceAppConfig(overrides: Partial<AppConfig> = {}): Promise<AppConfig> {
  const key = await generateEd25519Key("svc-ed-1");
  return {
    appId: "billing-app",
    issuer: "https://auth.billing.example",
    redirectUris: ["https://billing.example/callback"],
    allowedOrigins: ["https://billing.example"],
    providers: {
      google: {
        clientId: "google-cid-billing",
        clientSecret: "google-csec-billing",
        requireVerifiedEmail: true,
        allowedHostedDomains: ["acme.com"],
      },
      microsoft: {
        clientId: "ms-cid-billing",
        clientSecret: "ms-csec-billing",
        tenantPolicy: {
          mode: "single-tenant",
          tenantId: "11111111-1111-1111-1111-111111111111",
        },
      },
    },
    tokens: {
      accessTokenTtlSeconds: 600,
      refreshIdleTtlSeconds: 3600,
      refreshAbsoluteTtlSeconds: 86400,
      refreshTransport: "cookie",
      requireSpaPkce: true,
      signingKeys: [
        {
          kid: "svc-ed-1",
          alg: "EdDSA",
          active: true,
          privateKey: key.privatePem,
        },
      ],
    },
    branding: {
      title: "Acme <script>alert(1)</script> Billing",
      subtitle: 'Sign in "safely"',
      logoUrl: "https://billing.example/logo.png",
      primaryColor: "#1d4ed8",
      backgroundColor: "#f8fafc",
    },
    validation: {
      mode: "adapter",
      validator: {
        async validate() {
          return {
            enabled: true,
            appUserId: "usr_ada_101",
            claims: { plan: "enterprise" },
          };
        },
      },
    },
    ...overrides,
  };
}
