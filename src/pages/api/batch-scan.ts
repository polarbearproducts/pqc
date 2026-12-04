import type { APIRoute } from 'astro';
import { scanTarget, type ScanProtocol, type ScanResult } from '../../lib/scanner';
import { scanSshTarget } from '../../lib/sshScanner';
import { scanDnssecTarget } from '../../lib/dnssecScanner';
import { normalizeTargetInput, summarizeBatchResults, type BatchTarget } from '../../lib/batch';
import {
  BadRequestError,
  PayloadTooLargeError,
  batchRateLimiter,
  getClientKey,
  getCorsHeaders,
  readJsonBodyWithLimit
} from '../../lib/security';

const MAX_TARGETS = 50;
const CONCURRENCY = 4;
const MAX_BATCH_BODY_BYTES = 128 * 1024; // 128 KB

async function runWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runWorker() {
    while (true) {
      const current = nextIndex++;
      if (current >= items.length) break;
      results[current] = await worker(items[current]);
    }
  }

  const workers = Array.from({ length: Math.min(limit, items.length) }, () => runWorker());
  await Promise.all(workers);
  return results;
}

export const OPTIONS: APIRoute = async ({ request }) => {
  const corsHeaders = getCorsHeaders(request);
  if (!corsHeaders['Access-Control-Allow-Origin']) {
    return new Response(null, { status: 403 });
  }
  return new Response(null, { status: 204, headers: corsHeaders });
};

export const POST: APIRoute = async ({ request, clientAddress }) => {
  const corsHeaders = getCorsHeaders(request);

  const clientKey = getClientKey(request, clientAddress);
  const rate = batchRateLimiter.check(clientKey);
  if (!rate.allowed) {
    return new Response(
      JSON.stringify({ error: 'Batch scan rate limit exceeded. Please retry later.' }),
      {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': String(rate.retryAfterSec),
          ...corsHeaders
        }
      }
    );
  }

  try {
    const body = await readJsonBodyWithLimit<{ targets?: unknown[] }>(request, MAX_BATCH_BODY_BYTES);
    const rawTargets = Array.isArray(body?.targets) ? body.targets : [];

    if (rawTargets.length === 0) {
      return new Response(JSON.stringify({ error: 'No scan targets provided.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const targets: BatchTarget[] = [];
    const seen = new Set<string>();

    for (const item of rawTargets) {
      if (targets.length >= MAX_TARGETS) break;
      const itemObj = typeof item === 'object' && item !== null ? (item as Record<string, unknown>) : null;
      const hostStr = typeof item === 'string' ? item : String(itemObj?.host || '');
      const explicitProto: ScanProtocol | undefined =
        itemObj &&
        (itemObj.protocol === 'ssh' ||
          itemObj.protocol === 'dnssec' ||
          itemObj.protocol === 'dot' ||
          itemObj.protocol === 'doh' ||
          itemObj.protocol === 'ftps' ||
          itemObj.protocol === 'ftps-implicit' ||
          itemObj.protocol === 'smtp' ||
          itemObj.protocol === 'smtps' ||
          itemObj.protocol === 'tls')
          ? itemObj.protocol
          : undefined;
      const fallbackPort =
        explicitProto === 'ssh'
          ? 22
          : explicitProto === 'dnssec'
            ? 53
            : explicitProto === 'dot'
              ? 853
              : explicitProto === 'ftps'
                ? 21
                : explicitProto === 'ftps-implicit'
                  ? 990
                  : explicitProto === 'smtp'
                    ? 587
                    : explicitProto === 'smtps'
                      ? 465
                      : 443;
      const portNum = itemObj?.port ? Number(itemObj.port) : fallbackPort;
      const normalized = normalizeTargetInput(hostStr, isNaN(portNum) ? fallbackPort : portNum, explicitProto);
      if (!normalized) continue;
      const key = `${normalized.protocol || 'tls'}://${normalized.host.toLowerCase()}:${normalized.port}`;
      if (!seen.has(key)) {
        seen.add(key);
        targets.push(normalized);
      }
    }

    if (targets.length === 0) {
      return new Response(JSON.stringify({ error: 'No valid host targets found in request.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }

    const results: ScanResult[] = await runWithConcurrency(targets, CONCURRENCY, async (target) => {
      if (target.protocol === 'ssh') return scanSshTarget(target.host, target.port);
      if (target.protocol === 'dnssec') return scanDnssecTarget(target.host, target.port);
      if (target.protocol === 'ftps') {
        return scanTarget(target.host, target.port, { starttls: 'ftp', protocol: 'ftps' });
      }
      if (target.protocol === 'smtp') {
        return scanTarget(target.host, target.port, { starttls: 'smtp', protocol: 'smtp' });
      }
      return scanTarget(target.host, target.port, { protocol: target.protocol || 'tls' });
    });

    return new Response(
      JSON.stringify({
        generatedAt: new Date().toISOString(),
        truncated: rawTargets.length > MAX_TARGETS,
        summary: summarizeBatchResults(results),
        results
      }),
      {
        status: 200,
        headers: {
          'Content-Type': 'application/json',
          ...corsHeaders
        }
      }
    );
  } catch (err: unknown) {
    if (err instanceof PayloadTooLargeError) {
      return new Response(JSON.stringify({ error: err.message }), {
        status: 413,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
    if (err instanceof BadRequestError) {
      return new Response(JSON.stringify({ error: err.message }), {
        status: 400,
        headers: { 'Content-Type': 'application/json', ...corsHeaders }
      });
    }
    console.error('[api/batch-scan] Unhandled batch scan error:', err);
    return new Response(JSON.stringify({ error: 'An internal error occurred during batch scan.' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
};
