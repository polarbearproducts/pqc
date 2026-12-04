# Production build stage
# Note: Dependabot (.github/dependabot.yml) monitors base image updates; pinned to a SHA256 digest in CI.
FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS builder
WORKDIR /app
ENV ASTRO_TELEMETRY_DISABLED=1
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# Runner stage
FROM node:26-alpine@sha256:0b8e30cad39525bc7475b098af04fae90f37a981945a51bc129288087ec9129f AS runner
LABEL org.opencontainers.image.source="https://github.com/polarbearproducts/pqc"
LABEL org.opencontainers.image.description="Post-Quantum Cryptography (PQC) and NSA CNSA 1.0/2.0 Preparedness Auditor"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4321

# Install OpenSSL 3.5+ (Alpine 3.24+) for PQC key-exchange & STARTTLS probing
RUN apk add --no-cache openssl

COPY --from=builder --chown=node:node /app/package*.json ./
RUN npm ci --omit=dev && chown -R node:node /app/node_modules
COPY --from=builder --chown=node:node /app/dist ./dist

# Drop root privileges to built-in non-root node user (UID 1000)
USER node

EXPOSE 4321

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:4321/').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "./dist/server/entry.mjs"]
