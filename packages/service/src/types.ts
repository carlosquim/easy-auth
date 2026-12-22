import type {
  AppConfig,
  AppConfigProvider,
  AuditLogger,
  FetchLike,
  StoreAdapter,
} from "@easy-auth/core";

export type ServiceMode = "single-app" | "multi-app";

export interface RateLimitResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly resetAfterSeconds: number;
}

export interface RateLimiter {
  consume(key: string, limit: number, windowSeconds: number): Promise<RateLimitResult>;
}

export interface RateLimitPolicy {
  readonly loginMaxPerWindow?: number | undefined;
  readonly tokenMaxPerWindow?: number | undefined;
  readonly refreshMaxPerWindow?: number | undefined;
  readonly windowSeconds?: number | undefined;
}

export interface ServiceOptions {
  readonly mode: ServiceMode;
  /** Required in "single-app" mode so `/auth/*` routes resolve to this appId */
  readonly defaultAppId?: string | undefined;
  readonly appConfigProvider: AppConfigProvider;
  readonly store: StoreAdapter;
  readonly rateLimiter?: RateLimiter | undefined;
  readonly rateLimitPolicy?: RateLimitPolicy | undefined;
  /** Set true ONLY behind a trusted reverse proxy (e.g., Envoy/Nginx/Cloud Run) */
  readonly trustProxy?: boolean | undefined;
  readonly fetchImpl?: FetchLike | undefined;
  readonly auditLogger?: AuditLogger | undefined;
  readonly nowSeconds?: (() => number) | undefined;
}

export interface LoadedServiceConfig {
  readonly mode: ServiceMode;
  readonly defaultAppId?: string | undefined;
  readonly apps: readonly AppConfig[];
  readonly host: string;
  readonly port: number;
  readonly trustProxy: boolean;
  readonly storeBackend: "memory" | "sqlite" | "redis" | "postgres";
  readonly sqlitePath?: string | undefined;
  readonly rateLimitPolicy: Required<RateLimitPolicy>;
}
