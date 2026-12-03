import type { APIRoute } from 'astro';
import { scanTarget, type ScanProtocol } from '../../lib/scanner';
import { scanSshTarget } from '../../lib/sshScanner';

export const ALL: APIRoute = async ({ request, url }) => {
  let host = '';
  let protocol: ScanProtocol = 'tls';
  let port = 443;

  try {
    if (request.method === 'POST') {
      const body = await request.json();
      host = body.host || '';
      protocol = body.protocol === 'ssh' ? 'ssh' : 'tls';
      port = Number(body.port) || (protocol === 'ssh' ? 22 : 443);
    } else {
      host = url.searchParams.get('host') || '';
      protocol = url.searchParams.get('protocol') === 'ssh' ? 'ssh' : 'tls';
      port = Number(url.searchParams.get('port')) || (protocol === 'ssh' ? 22 : 443);
    }

    if (!host) {
      return new Response(JSON.stringify({ error: 'Missing target host parameter' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' }
      });
    }

    // Run the PQC & CNSA scan for the selected protocol
    const results =
      protocol === 'ssh'
        ? await scanSshTarget(host, port)
        : await scanTarget(host, port);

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
