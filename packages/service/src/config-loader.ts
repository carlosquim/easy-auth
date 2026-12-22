import { readFileSync } from "node:fs";
import { EasyAuthError, validateAppConfig, type AppConfig, type AuditLogger } from "@easy-auth/core";
import { z } from "zod";
import type { LoadedServiceConfig } from "./types.js";

const configFileSchema = z.object({
  mode: z.enum(["single-app", "multi-app"]).default("single-app"),
  defaultAppId: z.string().min(1).optional(),
  host: z.string().min(1).default("0.0.0.0"),
  port: z.number().int().min(1).max(65535).default(8080),
  trustProxy: z.boolean().default(false),
  storeBackend: z.enum(["memory", "sqlite", "redis", "postgres"]).default("sqlite"),
  sqlitePath: z.string().min(1).optional(),
  rateLimitPolicy: z
    .object({
      loginMaxPerWindow: z.number().int().min(1).default(30),
      tokenMaxPerWindow: z.number().int().min(1).default(30),
      refreshMaxPerWindow: z.number().int().min(1).default(60),
      windowSeconds: z.number().int().min(1).default(60),
    })
    .default({}),
  apps: z.array(z.unknown()).min(1, "At least one application configuration is required"),
});

/**
 * Loads and validates service configuration from JSON string, file (`EASY_AUTH_CONFIG_FILE`),
 * or JSON env var (`EASY_AUTH_CONFIG_JSON`). Fails fast at startup on invalid config.
 */
export function parseServiceConfig(rawJson: string, auditLogger?: AuditLogger): LoadedServiceConfig {
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawJson);
  } catch (cause) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "Service configuration is not valid JSON.",
      cause,
    });
  }

  const parsed = configFileSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: `Invalid service configuration: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
      cause: parsed.error,
    });
  }

  const apps: AppConfig[] = parsed.data.apps.map((rawApp) => validateAppConfig(rawApp as AppConfig, auditLogger));
  const defaultAppId =
    parsed.data.defaultAppId ?? (parsed.data.mode === "single-app" ? apps[0]!.appId : undefined);

  if (parsed.data.mode === "single-app" && defaultAppId === undefined) {
    throw new EasyAuthError({
      code: "INVALID_CONFIG",
      httpStatus: 500,
      publicMessage: "defaultAppId is required in single-app mode.",
    });
  }

  return {
    mode: parsed.data.mode,
    defaultAppId,
    apps,
    host: parsed.data.host,
    port: parsed.data.port,
    trustProxy: parsed.data.trustProxy,
    storeBackend: parsed.data.storeBackend,
    sqlitePath: parsed.data.sqlitePath,
    rateLimitPolicy: parsed.data.rateLimitPolicy,
  };
}

export function loadServiceConfigFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
  auditLogger?: AuditLogger,
): LoadedServiceConfig {
  const inlineJson = env["EASY_AUTH_CONFIG_JSON"];
  if (inlineJson !== undefined && inlineJson.trim().length > 0) {
    return parseServiceConfig(inlineJson, auditLogger);
  }
  const configPath = env["EASY_AUTH_CONFIG_FILE"];
  if (configPath !== undefined && configPath.trim().length > 0) {
    const fileText = readFileSync(configPath, "utf8");
    return parseServiceConfig(fileText, auditLogger);
  }
  throw new EasyAuthError({
    code: "INVALID_CONFIG",
    httpStatus: 500,
    publicMessage: "Set EASY_AUTH_CONFIG_FILE or EASY_AUTH_CONFIG_JSON to start easy-auth service.",
  });
}
