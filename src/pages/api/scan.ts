import type { APIRoute } from 'astro';
import { scanTarget, type ScanProtocol } from '../../lib/scanner';
import { scanSshTarget } from '../../lib/sshScanner';
import { scanDnssecTarget } from '../../lib/dnssecScanner';
import {
  BadRequestError,
  PayloadTooLargeError,
  getClientKey,
  getCorsHeaders,
  readJsonBodyWithLimit,
  scanRateLimiter,
  validateHost,
  validatePort,
  validateResolver
} from '../../lib/security';

const MAX_SCAN_BODY_BYTES = 16 * 1024; // 16 KB

function parseProtocol(raw?: unknown): ScanProtocol {
  if (
    raw === 'ssh' ||
    raw === 'dnssec' ||
    raw === 'dot' ||
    raw === 'doh' ||
    raw === 'ftps' ||
    raw === 'ftps-implicit' ||
    raw === 'smtp' ||
    raw === 'smtps'
  ) {
    return raw;
  }
  return 'tls';
}

function defaultPortForProtocol(protocol: ScanProtocol): number {
  switch (protocol) {
    case 'ssh':
      return 22;
    case 'dnssec':
      return 53;
    case 'dot':
      return 853;
    case 'ftps':
      return 21;
    case 'ftps-implicit':
      return 990;
    case 'smtp':
      return 587;
    case 'smtps':
      return 465;
    default:
      return 443;
  }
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
  const rate = scanRateLimiter.check(clientKey);
  if (!rate.allowed) {
    return new Response(
      JSON.stringify({ error: 'Rate limit exceeded. Please retry later.' }),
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
    const body = await readJsonBodyWithLimit<Record<string, unknown>>(request, MAX_SCAN_BODY_BYTES);
    const protocol = parseProtocol(body.protocol);
    const host = validateHost(body.host);
    const port = validatePort(body.port, defaultPortForProtocol(protocol));
    const rawResolver = typeof body.resolver === 'string' ? body.resolver.trim() : '';
    const resolver = rawResolver ? validateResolver(rawResolver) : undefined;

    if (!host) {
      return new Response(
        JSON.stringify({ error: 'Invalid or missing target host parameter.' }),
        {
          status: 400,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        }
      );
    }

    if (port === null) {
      return new Response(
        JSON.stringify({ error: 'Invalid target port. Must be an integer between 1 and 65535.' }),
        {
          status: 400,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        }
      );
    }

    if (rawResolver && !resolver) {
      return new Response(
        JSON.stringify({ error: 'Invalid DNS resolver address.' }),
        {
          status: 400,
          headers: { 'Content-Type': 'application/json', ...corsHeaders }
        }
      );
    }

    // Run the PQC & CNSA scan for the selected protocol
    let results;
    if (protocol === 'ssh') {
      results = await scanSshTarget(host, port);
    } else if (protocol === 'dnssec') {
      results = await scanDnssecTarget(host, port, resolver || undefined);
    } else if (protocol === 'ftps') {
      results = await scanTarget(host, port, { starttls: 'ftp', protocol: 'ftps' });
    } else if (protocol === 'smtp') {
      results = await scanTarget(host, port, { starttls: 'smtp', protocol: 'smtp' });
    } else {
      results = await scanTarget(host, port, { protocol });
    }

    return new Response(JSON.stringify(results), {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        ...corsHeaders
      }
    });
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
    console.error('[api/scan] Unhandled scan error:', err);
    return new Response(JSON.stringify({ error: 'An internal error occurred while scanning the target.' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json', ...corsHeaders }
    });
  }
};
