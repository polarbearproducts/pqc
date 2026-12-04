# Production build stage
FROM node:26-alpine AS builder
WORKDIR /app
ENV ASTRO_TELEMETRY_DISABLED=1
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

# Runner stage
FROM node:26-alpine AS runner
LABEL org.opencontainers.image.source="https://github.com/polarbearproducts/pqc"
LABEL org.opencontainers.image.description="Post-Quantum Cryptography (PQC) and NSA CNSA 1.0/2.0 Preparedness Auditor"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4321

# Install OpenSSL 3.5+ (Alpine 3.24+) for PQC key-exchange & STARTTLS probing
RUN apk add --no-cache openssl

COPY --from=builder /app/package*.json ./
RUN npm ci --omit=dev
COPY --from=builder /app/dist ./dist

EXPOSE 4321
CMD ["node", "./dist/server/entry.mjs"]
