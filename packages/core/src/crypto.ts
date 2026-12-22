import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual } from "node:crypto";
import { exportJWK, importJWK, importPKCS8, importSPKI, type CryptoKey, type JWK } from "jose";
import { EasyAuthError } from "./errors.js";
import type { SigningAlgorithm, SigningKeyConfig } from "./types.js";

const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9\-_]{43}$/;

/** Generates cryptographically random base64url token (default 256 bits). */
export function randomBase64Url(numBytes = 32): string {
  return randomBytes(numBytes).toString("base64url");
}

/** Lowercase hex SHA-256 digest used to hash tokens and transaction secrets at rest (SEC-012). */
export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Base64url SHA-256 digest for RFC 7636 PKCE S256 verification. */
export function computePkceChallengeS256(codeVerifier: string): string {
  return createHash("sha256").update(codeVerifier, "ascii").digest("base64url");
}

/** Validates PKCE verifier syntax (RFC 7636) and checks S256 match in constant time (SEC-001). */
export function verifyPkceChallengeS256(codeVerifier: string, expectedChallenge: string): boolean {
  if (!PKCE_VERIFIER_RE.test(codeVerifier) || !PKCE_CHALLENGE_RE.test(expectedChallenge)) {
    return false;
  }
  const actualChallenge = computePkceChallengeS256(codeVerifier);
  return constantTimeEqual(actualChallenge, expectedChallenge);
}

/** Validates syntactic format of a PKCE S256 challenge sent by an SPA client (SEC-001). */
export function isValidPkceChallengeSyntax(challenge: string): boolean {
  return PKCE_CHALLENGE_RE.test(challenge);
}

/**
 * Constant-time string comparison that hashes fixed-length digests before `timingSafeEqual`
 * so differing lengths never short-circuit or throw.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const digestA = createHash("sha256").update(a, "utf8").digest();
  const digestB = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(digestA, digestB) && a.length === b.length;
}

/** Computes `v1=<hex>` HMAC-SHA256 webhook signature over `${timestamp}.${rawBody}` (SEC-017). */
export function signWebhookPayload(secret: string, timestamp: number, rawBody: string): string {
  const signingInput = `${timestamp}.${rawBody}`;
  const mac = createHmac("sha256", secret).update(signingInput, "utf8").digest("hex");
  return `v1=${mac}`;
}

/** Strips private key material so only public JWK fields are published (SEC-011). */
export function toPublicJwk(jwk: JWK, kid: string, alg: SigningAlgorithm): JWK {
  const base: Record<string, unknown> = {
    kty: jwk.kty,
    kid,
    use: "sig",
    alg,
  };
  if (jwk.kty === "OKP") {
    base["crv"] = jwk.crv;
    base["x"] = jwk.x;
  } else if (jwk.kty === "RSA") {
    base["n"] = jwk.n;
    base["e"] = jwk.e;
  } else {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "Unsupported signing key type.",
    });
  }
  return base as JWK;
}

export interface ImportedSigningKey {
  readonly kid: string;
  readonly alg: SigningAlgorithm;
  readonly active: boolean;
  readonly privateKey?: CryptoKey | undefined;
  readonly publicJwk: JWK;
}

/**
 * Imports and validates a configured signing key, deriving its public JWK safely (SEC-009, SEC-011).
 */
export async function importSigningKey(config: SigningKeyConfig): Promise<ImportedSigningKey> {
  let privateKey: CryptoKey | undefined;
  let publicJwk: JWK | undefined;

  if (config.privateKey !== undefined) {
    if (typeof config.privateKey === "string") {
      privateKey = await importPKCS8(config.privateKey, config.alg);
      const derivedPubPem = createPublicKey(config.privateKey).export({
        type: "spki",
        format: "pem",
      });
      const pubKey = await importSPKI(String(derivedPubPem), config.alg);
      const exported = await exportJWK(pubKey);
      publicJwk = toPublicJwk(exported, config.kid, config.alg);
    } else {
      const imported = await importJWK(config.privateKey, config.alg);
      if (imported instanceof Uint8Array) {
        throw new EasyAuthError({
          code: "INVALID_CONFIG",
          httpStatus: 500,
          publicMessage: "Symmetric keys are prohibited for JWT signing.",
        });
      }
      privateKey = imported;
      publicJwk = toPublicJwk(config.privateKey, config.kid, config.alg);
    }
  }

  if (config.publicKey !== undefined && publicJwk === undefined) {
    if (typeof config.publicKey === "string") {
      const pubKey = await importSPKI(config.publicKey, config.alg);
      const exported = await exportJWK(pubKey);
      publicJwk = toPublicJwk(exported, config.kid, config.alg);
    } else {
      publicJwk = toPublicJwk(config.publicKey, config.kid, config.alg);
    }
  }

  if (publicJwk === undefined) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: `Signing key "${config.kid}" must provide publicKey or privateKey.`,
    });
  }

  if (config.active && privateKey === undefined) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: `Active signing key "${config.kid}" must include privateKey.`,
    });
  }

  return {
    kid: config.kid,
    alg: config.alg,
    active: config.active,
    privateKey,
    publicJwk,
  };
}
