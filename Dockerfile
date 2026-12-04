# Production build stage
# Note: Dependabot (.github/dependabot.yml) monitors base image updates; consider pinning to a SHA256 digest in CI.
FROM node:26-alpine AS builder
WORKDIR /app
ENV ASTRO_TELEMETRY_DISABLED=1
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# Production runtime dependencies stage
FROM node:26-alpine AS prod-deps
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

# Minimal hardened runner stage
FROM node:26-alpine AS runner
LABEL org.opencontainers.image.source="https://github.com/polarbearproducts/pqc"
LABEL org.opencontainers.image.description="Post-Quantum Cryptography (PQC) and NSA CNSA 1.0/2.0 Preparedness Auditor"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4321

# Upgrade Alpine base OS packages (e.g. busybox), install OpenSSL 3.5+, and remove
# build-time package managers (npm/yarn/corepack) and their bundled transitive deps (e.g. tar)
RUN apk upgrade --no-cache \
  && apk add --no-cache openssl \
  && rm -rf /usr/local/lib/node_modules/npm \
            /usr/local/lib/node_modules/corepack \
            /usr/local/bin/npm \
            /usr/local/bin/npx \
            /usr/local/bin/corepack \
            /usr/local/bin/yarn \
            /usr/local/bin/yarnpkg \
            /opt/yarn*

COPY --from=prod-deps --chown=node:node /app/package*.json ./
COPY --from=prod-deps --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/dist ./dist
COPY --from=builder --chown=node:node /app/server.mjs ./server.mjs

# Drop root privileges to built-in non-root node user (UID 1000)
USER node

EXPOSE 4321

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "const m = process.env.DISABLE_TLS === 'true' ? require('http') : require('https'); m.get({ host: '127.0.0.1', port: process.env.PORT || 4321, path: '/', rejectUnauthorized: false }, r => process.exit(r.statusCode < 500 ? 0 : 1)).on('error', () => process.exit(1));"

CMD ["node", "./server.mjs"]
