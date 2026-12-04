/**
 * Hardened TLS 1.3 + PQC HTTPS server entrypoint for containerized & self-hosted deployments.
 *
 * - Forces TLS 1.3 with CNSA-approved AES-256-GCM-SHA384.
 * - Negotiates PQC hybrid key exchange (SecP384r1MLKEM1024 / X25519MLKEM768) when supported by Node/OpenSSL.
 * - Automatically generates a self-signed ECDSA P-384 + SHA-384 certificate if no cert/key is mounted.
 * - Supports BYO certificates via TLS_CERT_PATH / TLS_KEY_PATH (or SERVER_CERT_PATH / SERVER_KEY_PATH).
 * - Set DISABLE_TLS=true to run plaintext HTTP (e.g., behind a TLS-terminating Ingress/proxy).
 */
import https from 'node:https';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';

process.env.ASTRO_NODE_AUTOSTART = 'disabled';

const HOST = process.env.HOST || '0.0.0.0';
const PORT = Number(process.env.PORT || 4321);
const DISABLE_TLS = process.env.DISABLE_TLS === 'true';
const STRICT_CNSA = process.env.TLS_STRICT_CNSA === 'true';

const CERT_DIR = process.env.TLS_CERT_DIR || '/tmp/pqc-auditor-tls';
const CERT_PATH =
  process.env.TLS_CERT_PATH || process.env.SERVER_CERT_PATH || path.join(CERT_DIR, 'server.crt');
const KEY_PATH =
  process.env.TLS_KEY_PATH || process.env.SERVER_KEY_PATH || path.join(CERT_DIR, 'server.key');
const SUBJECT_CN = (process.env.TLS_SUBJECT_CN || 'localhost').replace(/[^a-zA-Z0-9.\-_]/g, '');

/**
 * Generate a self-signed ECDSA P-384 + SHA-384 certificate (CNSA 1.0 compliant key/sig)
 * if no certificate files exist at CERT_PATH / KEY_PATH.
 */
function ensureCertificate() {
  if (fs.existsSync(CERT_PATH) && fs.existsSync(KEY_PATH)) {
    return { cert: fs.readFileSync(CERT_PATH), key: fs.readFileSync(KEY_PATH), generated: false };
  }

  fs.mkdirSync(path.dirname(CERT_PATH), { recursive: true });
  fs.mkdirSync(path.dirname(KEY_PATH), { recursive: true });

  const useMldsa87 = process.env.TLS_CERT_ALG?.toLowerCase() === 'mldsa87';
  const keyArgs = useMldsa87
    ? ['-newkey', 'mldsa87']
    : ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-sha384'];

  const san = `DNS:${SUBJECT_CN},DNS:localhost,IP:127.0.0.1`;

  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      ...keyArgs,
      '-nodes',
      '-days',
      '365',
      '-keyout',
      KEY_PATH,
      '-out',
      CERT_PATH,
      '-subj',
      `/CN=${SUBJECT_CN}/O=PQC Preparedness Auditor`,
      '-addext',
      `subjectAltName=${san}`
    ],
    { stdio: 'pipe' }
  );

  fs.chmodSync(KEY_PATH, 0o600);

  return {
    cert: fs.readFileSync(CERT_PATH),
    key: fs.readFileSync(KEY_PATH),
    generated: true
  };
}

/**
 * Pick the strongest PQC + CNSA key-exchange curve list accepted by the current Node/OpenSSL runtime.
 */
function resolveSupportedCurves() {
  const candidates = STRICT_CNSA
    ? [
        'SecP384r1MLKEM1024:MLKEM1024:secp384r1',
        'SecP384r1MLKEM1024:secp384r1',
        'secp384r1:secp521r1'
      ]
    : [
        'SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024:secp384r1',
        'X25519MLKEM768:secp384r1',
        'secp384r1:secp521r1'
      ];

  for (const curveList of candidates) {
    try {
      tls.createSecureContext({
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
        ecdhCurve: curveList
      });
      return curveList;
    } catch {
      // Try next fallback curve list
    }
  }
  return 'secp384r1';
}

const { handler } = await import('./dist/server/entry.mjs');

if (DISABLE_TLS) {
  const server = http.createServer(handler);
  server.listen(PORT, HOST, () => {
    console.log(`[pqc-auditor] HTTP server listening on http://${HOST}:${PORT} (DISABLE_TLS=true)`);
  });
} else {
  const { cert, key, generated } = ensureCertificate();
  const ecdhCurve = resolveSupportedCurves();

  const server = https.createServer(
    {
      key,
      cert,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
      ciphers: 'TLS_AES_256_GCM_SHA384',
      ecdhCurve,
      honorCipherOrder: true
    },
    handler
  );

  server.listen(PORT, HOST, () => {
    console.log(`[pqc-auditor] HTTPS (TLS 1.3) server listening on https://${HOST}:${PORT}`);
    console.log(`[pqc-auditor] Certificate: ${generated ? `self-signed (${CERT_PATH})` : `mounted (${CERT_PATH})`}`);
    console.log(`[pqc-auditor] Negotiable KEX groups: ${ecdhCurve}`);
    console.log(`[pqc-auditor] Cipher suite: TLS_AES_256_GCM_SHA384`);
  });
}
