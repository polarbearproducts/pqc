import type { APIRoute } from 'astro';
import { scanTarget, type ScanProtocol, type ScanResult } from '../../lib/scanner';
import { scanSshTarget } from '../../lib/sshScanner';
import { scanDnssecTarget } from '../../lib/dnssecScanner';
import { normalizeTargetInput, summarizeBatchResults, type BatchTarget } from '../../lib/batch';

const MAX_TARGETS = 50;
const CONCURRENCY = 4;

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

export const POST: APIRoute = async ({ request }) => {
  try {
    const body = await request.json();
    const rawTargets = Array.isArray(body?.targets) ? body.targets : [];

    if (rawTargets.length === 0) {
      return new Response(JSON.stringify({ error: 'No scan targets provided.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    const targets: BatchTarget[] = [];
    const seen = new Set<string>();

    for (const item of rawTargets) {
      if (targets.length >= MAX_TARGETS) break;
      const hostStr = typeof item === 'string' ? item : String(item?.host || '');
      const explicitProto: ScanProtocol | undefined =
        typeof item === 'object' &&
        (item?.protocol === 'ssh' ||
          item?.protocol === 'dnssec' ||
          item?.protocol === 'dot' ||
          item?.protocol === 'doh' ||
          item?.protocol === 'ftps' ||
          item?.protocol === 'ftps-implicit' ||
          item?.protocol === 'smtp' ||
          item?.protocol === 'smtps' ||
          item?.protocol === 'tls')
          ? item.protocol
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
      const portNum = typeof item === 'object' && item?.port ? Number(item.port) : fallbackPort;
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
        headers: { 'Content-Type': 'application/json' }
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
          'Access-Control-Allow-Origin': '*'
        }
      }
    );
  } catch (err: any) {
    return new Response(JSON.stringify({ error: err.message || 'Batch scan failed' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
};
