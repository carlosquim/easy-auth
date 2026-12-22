# syntax=docker/dockerfile:1

# ==========================================
# 1. BASE TOOLCHAIN
# ==========================================
FROM node:22-slim AS base
ENV PNPM_HOME="/pnpm"
ENV PATH="$PNPM_HOME:$PATH"
WORKDIR /workspace
RUN npm install -g pnpm@10.22.0 && npm cache clean --force

# ==========================================
# 2. OFFLINE STORE PREFETCH
# ==========================================
FROM base AS fetcher
COPY .npmrc package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/core/package.json packages/core/package.json
COPY packages/rbac/package.json packages/rbac/package.json
COPY packages/sdk/package.json packages/sdk/package.json
COPY packages/service/package.json packages/service/package.json
RUN pnpm fetch --frozen-lockfile

# ==========================================
# 3. OFFLINE BUILD & SECURITY VERIFICATION
# (Runnable completely offline via --network=none --target tester)
# ==========================================
FROM fetcher AS tester
COPY tsconfig.base.json ./
COPY packages ./packages
RUN pnpm install --offline --frozen-lockfile && \
    pnpm typecheck && \
    pnpm build && \
    pnpm test:security

# ==========================================
# 4. MATERIALIZE PRODUCTION BUNDLE (NO DEV DEPS)
# ==========================================
FROM tester AS prod-deploy
RUN pnpm --filter=@easy-auth/service --prod --legacy deploy --offline /prod/service

# ==========================================
# 5. HARDENED DISTROLESS NON-ROOT RUNTIME
# ==========================================
FROM gcr.io/distroless/nodejs22-debian12:nonroot AS runner
WORKDIR /app
ENV NODE_ENV=production

COPY --from=prod-deploy --chown=65532:65532 /prod/service/package.json ./package.json
COPY --from=prod-deploy --chown=65532:65532 /prod/service/node_modules ./node_modules
COPY --from=prod-deploy --chown=65532:65532 /prod/service/dist ./dist

USER 65532:65532
EXPOSE 8080

CMD ["dist/server.js"]
