import type { APIRoute } from 'astro';
import { scanTarget, type ScanProtocol, type ScanResult } from '../../lib/scanner';
import { scanSshTarget } from '../../lib/sshScanner';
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
        typeof item === 'object' && item?.protocol === 'ssh'
          ? 'ssh'
          : typeof item === 'object' && item?.protocol === 'tls'
            ? 'tls'
            : undefined;
      const fallbackPort = explicitProto === 'ssh' ? 22 : 443;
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

    const results: ScanResult[] = await runWithConcurrency(targets, CONCURRENCY, (target) =>
      target.protocol === 'ssh'
        ? scanSshTarget(target.host, target.port)
        : scanTarget(target.host, target.port)
    );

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
