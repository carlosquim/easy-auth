import { z } from "zod";
import { EasyAuthError } from "./errors.js";
import type { AppConfig, AppConfigProvider, AuditLogger, PrimitiveClaimValue } from "./types.js";

const APP_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CLAIM_KEY_RE = /^[a-zA-Z0-9_.-]{1,64}$/;

const PROTOTYPE_POLLUTION_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export const appClaimsSchema = z
  .record(
    z
      .string()
      .regex(CLAIM_KEY_RE)
      .refine((k) => !PROTOTYPE_POLLUTION_KEYS.has(k), "Reserved property name is prohibited"),
    z.union([z.string(), z.number().finite(), z.boolean()]),
  )
  .refine((claims) => Object.keys(claims).length <= 16, "app_claims supports at most 16 keys")
  .refine((claims) => Buffer.byteLength(JSON.stringify(claims), "utf8") <= 2048, "app_claims must be <= 2048 bytes");

export const validationWebhookResponseSchema = z
  .object({
    enabled: z.boolean(),
    appUserId: z.string().min(1).max(128).optional(),
    reason: z.string().max(256).optional(),
    claims: appClaimsSchema.optional(),
  })
  .strict();

export function sanitizeAppClaims(
  claims: Readonly<Record<string, PrimitiveClaimValue>> | undefined,
): Readonly<Record<string, PrimitiveClaimValue>> | undefined {
  if (claims === undefined) {
    return undefined;
  }
  const parsed = appClaimsSchema.safeParse(claims);
  if (!parsed.success) {
    throw new EasyAuthError({
      code: "VALIDATION_UNAVAILABLE",
      httpStatus: 503,
      publicMessage: "User validation response exceeded claim limits.",
      oauthError: "validation_unavailable",
    });
  }
  return { ...parsed.data };
}

function isLocalhostUrl(parsed: URL): boolean {
  return (
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "::1" || parsed.hostname === "[::1]")
  );
}

function validateWebUrl(raw: string, allowLocalHttp: boolean, allowPath = true): string | null {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return "Invalid URL syntax";
  }
  if (parsed.hash !== "") {
    return "URL fragments are prohibited";
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return "Embedded URL credentials are prohibited";
  }
  if (parsed.protocol !== "https:" && !(allowLocalHttp && isLocalhostUrl(parsed))) {
    return "HTTPS is required outside local development mode";
  }
  if (!allowPath && (parsed.pathname !== "/" || parsed.search !== "")) {
    return "Origin URL must not include path or query";
  }
  return null;
}

const googleProviderSchema = z.object({
  clientId: z.string().min(1),
  clientSecret: z.string().min(1),
  requireVerifiedEmail: z.boolean().optional(),
  allowedHostedDomains: z
    .array(z.string().min(1).max(253))
    .optional()
    .transform((domains) => domains?.map((d) => d.trim().toLowerCase())),
  scopes: z.array(z.string().min(1)).optional(),
});

const microsoftTenantPolicySchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("single-tenant"),
    tenantId: z.string().regex(UUID_RE, "Microsoft tenantId must be a valid UUID"),
  }),
  z.object({
    mode: z.literal("multi-tenant-allowlist"),
    allowedTenantIds: z
      .array(z.string().regex(UUID_RE, "Microsoft allowedTenantIds entries must be valid UUIDs"))
      .min(1, "multi-tenant-allowlist requires at least one tenant ID"),
  }),
  z.object({
    mode: z.literal("multi-tenant-any"),
    allowUnverifiedEmails: z.literal(false).optional(),
  }),
]);

const microsoftProviderSchema = z.object({
  clientId: z.string().min(1),
  clientSecret: z.string().min(1),
  tenantPolicy: microsoftTenantPolicySchema,
  requireVerifiedEmail: z.boolean().optional(),
  unverifiedEmailPolicy: z.enum(["reject", "omit_email"]).optional(),
  scopes: z.array(z.string().min(1)).optional(),
});

const jwkSchema = z.record(z.unknown());

const signingKeySchema = z.object({
  kid: z.string().min(1).max(128),
  alg: z.enum(["EdDSA", "RS256"]),
  active: z.boolean(),
  privateKey: z.union([z.string().min(1), jwkSchema]).optional(),
  publicKey: z.union([z.string().min(1), jwkSchema]).optional(),
});

const brandingSchema = z.object({
  title: z.string().min(1).max(80).optional(),
  subtitle: z.string().min(1).max(160).optional(),
  logoUrl: z
    .string()
    .url()
    .refine((u) => new URL(u).protocol === "https:", "logoUrl must use https:")
    .optional(),
  primaryColor: z.string().regex(HEX_COLOR_RE, "primaryColor must be #RRGGBB").optional(),
  backgroundColor: z.string().regex(HEX_COLOR_RE, "backgroundColor must be #RRGGBB").optional(),
});

const validationSchema = z.discriminatedUnion("mode", [
  z.object({ mode: z.literal("disabled") }),
  z.object({
    mode: z.literal("webhook"),
    url: z.string().url(),
    secret: z.string().min(16, "Webhook secret must be at least 16 characters"),
    previousSecret: z.string().min(16).optional(),
    timeoutMs: z.number().int().min(500).max(10_000).optional(),
    maxRetries: z.union([z.literal(0), z.literal(1)]).optional(),
    blockPrivateIps: z.boolean().optional(),
    allowInsecureLocalHttp: z.boolean().optional(),
  }),
  z.object({
    mode: z.literal("adapter"),
    validator: z.object({
      validate: z.function(),
    }),
    timeoutMs: z.number().int().min(100).max(10_000).optional(),
  }),
]);

  // Reserved key validation handled directly by appClaimsSchema


const appConfigSchema = z
  .object({
    appId: z.string().regex(APP_ID_RE, "appId must match ^[a-zA-Z0-9._-]{1,64}$"),
    issuer: z.string().url(),
    redirectUris: z.array(z.string().min(1)).min(1, "At least one redirectUri is required"),
    allowedOrigins: z.array(z.string().min(1)).default([]),
    allowInsecureLocalDev: z.boolean().optional(),
    providers: z
      .object({
        google: googleProviderSchema.optional(),
        microsoft: microsoftProviderSchema.optional(),
      })
      .refine(
        (p) => p.google !== undefined || p.microsoft !== undefined,
        "At least one provider (google or microsoft) must be enabled",
      ),
    tokens: z.object({
      accessTokenTtlSeconds: z.number().int().min(60).max(900).optional(),
      refreshIdleTtlSeconds: z.number().int().min(60).max(31_536_000).optional(),
      refreshAbsoluteTtlSeconds: z.number().int().min(60).max(31_536_000).optional(),
      refreshTransport: z.enum(["cookie", "body"]).optional(),
      requireSpaPkce: z.boolean().optional(),
      signingKeys: z.array(signingKeySchema).min(1, "At least one signing key is required"),
    }),
    branding: brandingSchema.optional(),
    validation: validationSchema.optional(),
  })
  .superRefine((cfg, ctx) => {
    const allowLocal = cfg.allowInsecureLocalDev === true;

    const issuerErr = validateWebUrl(cfg.issuer, allowLocal, true);
    if (issuerErr !== null) {
      ctx.addIssue({ code: "custom", path: ["issuer"], message: `issuer: ${issuerErr}` });
    }

    for (let i = 0; i < cfg.redirectUris.length; i++) {
      const uri = cfg.redirectUris[i]!;
      if (uri.includes("*")) {
        ctx.addIssue({
          code: "custom",
          path: ["redirectUris", i],
          message: "Wildcards are prohibited in redirectUris (SEC-003)",
        });
      }
      const err = validateWebUrl(uri, allowLocal, true);
      if (err !== null) {
        ctx.addIssue({ code: "custom", path: ["redirectUris", i], message: `redirectUri: ${err}` });
      }
    }

    for (let i = 0; i < cfg.allowedOrigins.length; i++) {
      const origin = cfg.allowedOrigins[i]!;
      if (origin === "*" || origin.includes("*")) {
        ctx.addIssue({
          code: "custom",
          path: ["allowedOrigins", i],
          message: "Wildcards are prohibited in allowedOrigins (SEC-014)",
        });
        continue;
      }
      const err = validateWebUrl(origin, allowLocal, false);
      if (err !== null) {
        ctx.addIssue({ code: "custom", path: ["allowedOrigins", i], message: `allowedOrigin: ${err}` });
      }
    }

    const activeKeys = cfg.tokens.signingKeys.filter((k) => k.active);
    if (activeKeys.length !== 1) {
      ctx.addIssue({
        code: "custom",
        path: ["tokens", "signingKeys"],
        message: "Exactly one signing key must have active: true",
      });
    }
    const kidSet = new Set<string>();
    for (const key of cfg.tokens.signingKeys) {
      if (kidSet.has(key.kid)) {
        ctx.addIssue({
          code: "custom",
          path: ["tokens", "signingKeys"],
          message: `Duplicate signing key kid "${key.kid}"`,
        });
      }
      kidSet.add(key.kid);
      if (key.active && key.privateKey === undefined) {
        ctx.addIssue({
          code: "custom",
          path: ["tokens", "signingKeys"],
          message: `Active key "${key.kid}" requires privateKey`,
        });
      }
    }

    const idle = cfg.tokens.refreshIdleTtlSeconds ?? 604_800;
    const abs = cfg.tokens.refreshAbsoluteTtlSeconds ?? 2_592_000;
    if (abs < idle) {
      ctx.addIssue({
        code: "custom",
        path: ["tokens", "refreshAbsoluteTtlSeconds"],
        message: "refreshAbsoluteTtlSeconds must be >= refreshIdleTtlSeconds",
      });
    }

    if (cfg.validation?.mode === "webhook") {
      const allowHookHttp = cfg.validation.allowInsecureLocalHttp === true;
      const hookErr = validateWebUrl(cfg.validation.url, allowHookHttp, true);
      if (hookErr !== null) {
        ctx.addIssue({
          code: "custom",
          path: ["validation", "url"],
          message: `validation.url: ${hookErr}`,
        });
      }
    }
  });

/**
 * Validates and normalizes an `AppConfig`, throwing `EasyAuthError(INVALID_CONFIG)` on failure.
 */
export function validateAppConfig(config: AppConfig, auditLogger?: AuditLogger): AppConfig {
  const parsed = appConfigSchema.safeParse(config);
  if (!parsed.success) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: `Invalid application configuration: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
      cause: parsed.error,
    });
  }

  if (parsed.data.providers.microsoft?.tenantPolicy.mode === "multi-tenant-any") {
    auditLogger?.log({
      severity: "warn",
      event: "microsoft_multi_tenant_any_enabled",
      appId: parsed.data.appId,
      provider: "microsoft",
      detail: "Microsoft tenantPolicy is set to multi-tenant-any; ensure your app validates allowed tenants or users downstream.",
      timestamp: Math.floor(Date.now() / 1000),
    });
  }

  return parsed.data as unknown as AppConfig;
}

export class InMemoryAppConfigProvider implements AppConfigProvider {
  private readonly configs = new Map<string, AppConfig>();

  public constructor(configs: readonly AppConfig[], auditLogger?: AuditLogger) {
    for (const cfg of configs) {
      const validated = validateAppConfig(cfg, auditLogger);
      if (this.configs.has(validated.appId)) {
        throw new EasyAuthError({
          code: "INVALID_CONFIG",
          httpStatus: 500,
          publicMessage: `Duplicate appId "${validated.appId}" in configuration.`,
        });
      }
      this.configs.set(validated.appId, validated);
    }
  }

  public async getAppConfig(appId: string): Promise<AppConfig | null> {
    return this.configs.get(appId) ?? null;
  }
}
