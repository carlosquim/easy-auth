import { InMemoryAppConfigProvider, MemoryStoreAdapter, type AuditEvent, type StoreAdapter } from "@easy-auth/core";
import { serve } from "@hono/node-server";
import { createEasyAuthApp } from "./app.js";
import { loadServiceConfigFromEnv } from "./config-loader.js";
import { SqliteStoreAdapter } from "./stores/sqlite.js";

function createJsonAuditLogger() {
  return {
    log(event: AuditEvent): void {
      process.stdout.write(`${JSON.stringify(event)}\n`);
    },
  };
}

function main(): void {
  const auditLogger = createJsonAuditLogger();
  const cfg = loadServiceConfigFromEnv(process.env, auditLogger);

  let store: StoreAdapter;
  let sqliteCloser: (() => void) | undefined;

  if (cfg.storeBackend === "sqlite") {
    const sqlite = new SqliteStoreAdapter({ path: cfg.sqlitePath ?? ":memory:" });
    store = sqlite;
    sqliteCloser = () => sqlite.close();
  } else if (cfg.storeBackend === "memory") {
    store = new MemoryStoreAdapter();
  } else {
    throw new Error(
      `Store backend "${cfg.storeBackend}" requires programmatic Redis/Postgres client injection via createEasyAuthApp().`,
    );
  }

  const appConfigProvider = new InMemoryAppConfigProvider(cfg.apps, auditLogger);
  const app = createEasyAuthApp({
    mode: cfg.mode,
    defaultAppId: cfg.defaultAppId,
    appConfigProvider,
    store,
    trustProxy: cfg.trustProxy,
    rateLimitPolicy: cfg.rateLimitPolicy,
    auditLogger,
  });

  const server = serve({
    fetch: app.fetch,
    hostname: cfg.host,
    port: cfg.port,
  });

  const shutdown = (): void => {
    server.close(() => {
      sqliteCloser?.();
      process.exit(0);
    });
  };

  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

main();
