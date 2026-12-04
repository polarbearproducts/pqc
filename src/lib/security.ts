const HOSTNAME_LABEL_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isValidIPv6(ip: string): boolean {
  if (!ip.includes(':') || ip.length > 45 || /[^0-9a-fA-F:.]/.test(ip)) return false;
  const doubleColons = ip.split('::');
  if (doubleColons.length > 2) return false;
  const segments = ip.split(':').filter((s) => s.length > 0);
  if (doubleColons.length === 1 && segments.length !== 8) return false;
  if (doubleColons.length === 2 && segments.length >= 8) return false;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg.includes('.')) {
      // IPv4-mapped IPv6 suffix must be the last segment
      if (i !== segments.length - 1 || !IPV4_RE.test(seg)) return false;
    } else if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) {
      return false;
    }
  }
  return true;
}

export function isValidIpAddress(value: string): boolean {
  return IPV4_RE.test(value) || isValidIPv6(value);
}

export class PayloadTooLargeError extends Error {
  constructor(message = 'Request payload exceeds maximum allowed size.') {
    super(message);
    this.name = 'PayloadTooLargeError';
  }
}

export class BadRequestError extends Error {
  constructor(message = 'Invalid request payload.') {
    super(message);
    this.name = 'BadRequestError';
  }
}

/**
 * Strictly validate a target hostname or IPv4/IPv6 literal.
 * Rejects leading hyphens (prevents CLI argument injection), control chars,
 * oversized labels (>63 bytes), and oversized hostnames (>253 bytes).
 */
export function validateHost(rawHost: unknown): string | null {
  if (typeof rawHost !== 'string') return null;
  let trimmed = rawHost.trim();
  if (!trimmed) return null;

  // Allow bracketed IPv6 literals like [::1]
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1);
    return isValidIPv6(inner) ? inner : null;
  }

  // Accept valid IPv4 or bare IPv6 literals
  if (isValidIpAddress(trimmed)) {
    return trimmed;
  }

  // Strip a single trailing root dot for FQDNs
  if (trimmed.endsWith('.')) {
    trimmed = trimmed.slice(0, -1);
  }

  if (!trimmed || trimmed.length > 253 || trimmed.startsWith('-')) {
    return null;
  }

  const labels = trimmed.split('.');
  for (const label of labels) {
    if (!HOSTNAME_LABEL_RE.test(label)) {
      return null;
    }
  }

  return trimmed;
}

/**
 * Strictly validate a TCP/UDP port number (integer in 1..65535).
 */
export function validatePort(rawPort: unknown, fallback?: number): number | null {
  if (rawPort === undefined || rawPort === null || rawPort === '') {
    if (fallback !== undefined && Number.isInteger(fallback) && fallback >= 1 && fallback <= 65535) {
      return fallback;
    }
    return null;
  }

  const num = typeof rawPort === 'number' ? rawPort : Number(String(rawPort).trim());
  if (!Number.isInteger(num) || num < 1 || num > 65535) {
    return null;
  }
  return num;
}

/**
 * Validate an optional DNS resolver address (IPv4, IPv6, or RFC 1123 hostname).
 */
export function validateResolver(rawResolver: unknown): string | null {
  return validateHost(rawResolver);
}

/**
 * Read and parse a JSON request body with a strict byte limit.
 */
export async function readJsonBodyWithLimit<T = Record<string, unknown>>(
  request: Request,
  maxBytes: number
): Promise<T> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (!Number.isNaN(declared) && declared > maxBytes) {
      throw new PayloadTooLargeError(`Request body exceeds ${maxBytes} byte limit.`);
    }
  }

  if (!request.body) {
    throw new BadRequestError('Empty request body.');
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLargeError(`Request body exceeds ${maxBytes} byte limit.`);
      }
      chunks.push(value);
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const text = new TextDecoder('utf-8').decode(combined);
  if (!text.trim()) {
    throw new BadRequestError('Empty JSON body.');
  }

  try {
    return JSON.parse(text) as T;
  } catch {
    throw new BadRequestError('Malformed JSON body.');
  }
}

/**
 * Counting semaphore to cap global concurrent subprocesses / scans.
 */
export class Semaphore {
  private active = 0;
  private readonly queue: Array<() => void> = [];
  private readonly maxConcurrent: number;

  constructor(maxConcurrent: number) {
    this.maxConcurrent = Math.max(1, Math.floor(maxConcurrent));
  }

  async acquire(): Promise<void> {
    if (this.active < this.maxConcurrent) {
      this.active++;
      return;
    }
    await new Promise<void>((resolve) => {
      this.queue.push(resolve);
    });
    this.active++;
  }

  release(): void {
    this.active = Math.max(0, this.active - 1);
    const next = this.queue.shift();
    if (next) next();
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    await this.acquire();
    try {
      return await fn();
    } finally {
      this.release();
    }
  }
}

const env = typeof process !== 'undefined' && process.env ? process.env : {};
const maxOpenSsl = Number(env.MAX_CONCURRENT_OPENSSL) || 16;
export const opensslSemaphore = new Semaphore(maxOpenSsl);

/**
 * Simple in-memory fixed-window rate limiter keyed by client identifier (IP).
 */
export class FixedWindowRateLimiter {
  private readonly hits = new Map<string, { count: number; resetAt: number }>();
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxEntries: number;

  constructor(maxRequests: number, windowMs: number, maxEntries = 10000) {
    this.maxRequests = Math.max(1, maxRequests);
    this.windowMs = Math.max(1000, windowMs);
    this.maxEntries = maxEntries;
  }

  check(key: string, now = Date.now()): { allowed: boolean; retryAfterSec: number; remaining: number } {
    if (this.hits.size >= this.maxEntries) {
      this.prune(now);
    }

    const existing = this.hits.get(key);
    if (!existing || now >= existing.resetAt) {
      this.hits.set(key, { count: 1, resetAt: now + this.windowMs });
      return {
        allowed: true,
        retryAfterSec: 0,
        remaining: Math.max(0, this.maxRequests - 1)
      };
    }

    if (existing.count >= this.maxRequests) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
        remaining: 0
      };
    }

    existing.count++;
    return {
      allowed: true,
      retryAfterSec: 0,
      remaining: Math.max(0, this.maxRequests - existing.count)
    };
  }

  private prune(now: number): void {
    for (const [k, v] of this.hits.entries()) {
      if (now >= v.resetAt) {
        this.hits.delete(k);
      }
    }
  }
}

export const scanRateLimiter = new FixedWindowRateLimiter(
  Number(env.RATE_LIMIT_SCAN_PER_MIN) || 30,
  60_000
);

export const batchRateLimiter = new FixedWindowRateLimiter(
  Number(env.RATE_LIMIT_BATCH_PER_MIN) || 6,
  60_000
);

/**
 * Extract a client identifier for rate limiting.
 */
export function getClientKey(request: Request, clientAddress?: string): string {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }
  return clientAddress || 'unknown';
}

/**
 * Compute CORS headers based on explicit ALLOWED_ORIGINS env var.
 * Defaults to same-origin only (no Access-Control-Allow-Origin header).
 */
export function getCorsHeaders(
  request: Request,
  allowedOriginsEnv = env.ALLOWED_ORIGINS
): Record<string, string> {
  if (!allowedOriginsEnv) return {};
  const origin = request.headers.get('origin');
  if (!origin) return {};

  const allowed = allowedOriginsEnv
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);

  if (allowed.includes(origin)) {
    return {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      Vary: 'Origin'
    };
  }
  return {};
}
