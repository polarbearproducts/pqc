import type { APIRoute } from 'astro';
import { scanTarget, type ScanProtocol } from '../../lib/scanner';
import { scanSshTarget } from '../../lib/sshScanner';
import { scanDnssecTarget } from '../../lib/dnssecScanner';

function parseProtocol(raw?: string | null): ScanProtocol {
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

export const ALL: APIRoute = async ({ request, url }) => {
  let host = '';
  let protocol: ScanProtocol = 'tls';
  let port = 443;
  let resolver = '';

  try {
    if (request.method === 'POST') {
      const body = await request.json();
      host = body.host || '';
      protocol = parseProtocol(body.protocol);
      port = Number(body.port) || defaultPortForProtocol(protocol);
      resolver = typeof body.resolver === 'string' ? body.resolver : '';
    } else {
      host = url.searchParams.get('host') || '';
      protocol = parseProtocol(url.searchParams.get('protocol'));
      port = Number(url.searchParams.get('port')) || defaultPortForProtocol(protocol);
      resolver = url.searchParams.get('resolver') || '';
    }

    if (!host) {
      return new Response(JSON.stringify({ error: 'Missing target host parameter' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      });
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
        // Enable CORS for testing
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
      }
    });

  } catch (err: any) {
    return new Response(JSON.stringify({ error: err.message || 'An internal error occurred' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }
};
