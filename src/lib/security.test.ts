import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {
  BadRequestError,
  FixedWindowRateLimiter,
  PayloadTooLargeError,
  Semaphore,
  getCorsHeaders,
  readJsonBodyWithLimit,
  validateHost,
  validatePort,
  validateResolver
} from './security.ts';
import { csvEscape, exportResultsToCsv, normalizeTargetInput } from './batch.ts';
import {
  encodeDnsName,
  isMatchingDnsUdpResponse,
  parseDnsResponse,
  scanDnssecTarget
} from './dnssecScanner.ts';
import { openFtpStartTlsSocket, openSmtpStartTlsSocket, scanTarget } from './scanner.ts';
import { scanSshTarget } from './sshScanner.ts';
import {
  assessCnsaCompliance,
  evaluateCertificateKey,
  evaluateCertificateSignature,
  evaluateSshHostKey
} from './cnsa.ts';
import type { ScanResult } from './scanner.ts';

function startLocalTcpServer(onConnection: (socket: net.Socket) => void): Promise<{ server: net.Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = net.createServer(onConnection);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind local TCP test server'));
        return;
      }
      resolve({ server, port: addr.port });
    });
  });
}

describe('Security Validation, Rate Limiting & CORS', () => {
  it('validates hostnames and IPv4/IPv6 while rejecting argument injection and malformed hosts', () => {
    assert.equal(validateHost('cloudflare.com'), 'cloudflare.com');
    assert.equal(validateHost('cloudflare.com.'), 'cloudflare.com');
    assert.equal(validateHost('10.0.0.1'), '10.0.0.1');
    assert.equal(validateHost('::1'), '::1');
    assert.equal(validateHost('[2001:4860:4860::8888]'), '2001:4860:4860::8888');

    // Leading hyphens (OpenSSL CLI argument injection vectors)
    assert.equal(validateHost('-keylog_file'), null);
    assert.equal(validateHost('--help'), null);
    assert.equal(validateHost('-servername'), null);

    // Invalid characters, underscores, spaces, shell chars, oversized labels
    assert.equal(validateHost('bad_host.local'), null);
    assert.equal(validateHost('host;whoami'), null);
    assert.equal(validateHost('host\n.com'), null);
    assert.equal(validateHost(`${'a'.repeat(64)}.example.com`), null);
    assert.equal(validateHost(''), null);
    assert.equal(validateHost(null), null);

    // normalizeTargetInput also rejects leading-hyphen hosts
    assert.equal(normalizeTargetInput('-verify'), null);
    assert.equal(validateResolver('-bad'), null);
  });

  it('strictly validates ports in 1..65535', () => {
    assert.equal(validatePort(443), 443);
    assert.equal(validatePort('8443'), 8443);
    assert.equal(validatePort(undefined, 443), 443);
    assert.equal(validatePort('', 22), 22);

    assert.equal(validatePort(0), null);
    assert.equal(validatePort(-1), null);
    assert.equal(validatePort(65536), null);
    assert.equal(validatePort(443.5), null);
    assert.equal(validatePort(NaN), null);
    assert.equal(validatePort('abc'), null);
  });

  it('enforces JSON request body byte limits', async () => {
    const okReq = new Request('http://localhost/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: 'cloudflare.com' })
    });
    const parsed = await readJsonBodyWithLimit<{ host: string }>(okReq, 1024);
    assert.equal(parsed.host, 'cloudflare.com');

    const oversizedReq = new Request('http://localhost/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host: 'a'.repeat(2048) })
    });
    await assert.rejects(() => readJsonBodyWithLimit(oversizedReq, 256), PayloadTooLargeError);

    const malformedReq = new Request('http://localhost/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad json'
    });
    await assert.rejects(() => readJsonBodyWithLimit(malformedReq, 1024), BadRequestError);
  });

  it('enforces global concurrency cap via Semaphore', async () => {
    const sem = new Semaphore(2);
    let active = 0;
    let peak = 0;

    await Promise.all(
      Array.from({ length: 8 }, () =>
        sem.run(async () => {
          active++;
          peak = Math.max(peak, active);
          await new Promise((r) => setTimeout(r, 15));
          active--;
        })
      )
    );

    assert.equal(peak, 2);
    assert.equal(active, 0);
  });

  it('enforces fixed-window per-client rate limits', () => {
    const limiter = new FixedWindowRateLimiter(2, 10_000);
    const t0 = 1_000_000;
    assert.equal(limiter.check('10.0.0.1', t0).allowed, true);
    assert.equal(limiter.check('10.0.0.1', t0 + 100).allowed, true);
    const blocked = limiter.check('10.0.0.1', t0 + 200);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSec >= 1);

    // Different client is unaffected
    assert.equal(limiter.check('10.0.0.2', t0 + 200).allowed, true);

    // Window resets
    assert.equal(limiter.check('10.0.0.1', t0 + 10_001).allowed, true);
  });

  it('defaults CORS to same-origin only and echoes explicitly allowed origins', () => {
    const req = new Request('http://localhost/api/scan', {
      headers: { Origin: 'https://evil.example' }
    });
    assert.deepEqual(getCorsHeaders(req, ''), {});
    assert.deepEqual(getCorsHeaders(req, 'https://audit.corp.local'), {});

    const allowedReq = new Request('http://localhost/api/scan', {
      headers: { Origin: 'https://audit.corp.local' }
    });
    const headers = getCorsHeaders(allowedReq, 'https://audit.corp.local, https://ops.corp.local');
    assert.equal(headers['Access-Control-Allow-Origin'], 'https://audit.corp.local');
    assert.equal(headers['Vary'], 'Origin');
  });
});

describe('CSV Formula Injection Neutralization', () => {
  it('prefixes dangerous spreadsheet formula triggers in csvEscape and exportResultsToCsv', () => {
    assert.equal(csvEscape('=CMD|" /C calc"!A0'), `"'=CMD|"" /C calc""!A0"`);
    assert.equal(csvEscape('+1+1'), `'+1+1`);
    assert.equal(csvEscape('-2+3'), `'-2+3`);
    assert.equal(csvEscape('@SUM(1,2)'), `"'@SUM(1,2)"`);
    assert.equal(csvEscape('  =HYPERLINK("http://evil")'), `"'  =HYPERLINK(""http://evil"")"`);
    assert.equal(csvEscape('\t=1+1'), `'\t=1+1`);
    assert.equal(csvEscape('cloudflare.com'), 'cloudflare.com');

    const maliciousResult: ScanResult = {
      host: 'target.example',
      port: 443,
      success: true,
      tlsVersion: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'X25519',
      isPqcKeyExchange: false,
      isPqcCertificate: false,
      isQuantumReady: false,
      isHybrid: false,
      certificates: [
        {
          subject: '=HYPERLINK("https://evil.example","click")',
          issuer: 'CN=EvilCA',
          publicKeyAlgorithm: 'EC, (prime256v1)',
          signatureAlgorithm: 'ecdsa-with-SHA256',
          validFrom: '2026-01-01',
          validTo: '2027-01-01',
          isPqc: false
        }
      ]
    };

    const csv = exportResultsToCsv([maliciousResult]);
    assert.ok(csv.includes(`"'=HYPERLINK(""https://evil.example"",""click"")"`));
  });
});

describe('DNSSEC Parser & UDP Spoofing Protection', () => {
  it('rejects oversized DNS labels and domains in encodeDnsName', () => {
    assert.throws(() => encodeDnsName(`${'a'.repeat(64)}.example.com`), /Invalid DNS label length/);
    assert.throws(() => encodeDnsName(`${'a'.repeat(50)}.`.repeat(6)), /exceeds 253/);
  });

  it('handles malformed qdCount safely in parseDnsResponse', () => {
    const malformed = Buffer.alloc(12);
    malformed.writeUInt16BE(0x1234, 0);
    malformed.writeUInt16BE(0x8180, 2);
    malformed.writeUInt16BE(65535, 4); // Huge qdCount with no question bytes
    const parsed = parseDnsResponse(malformed);
    assert.equal(parsed.dnskeys.length, 0);
  });

  it('verifies TXID, QR=1, and source IP/port for UDP DNS responses', () => {
    const validResp = Buffer.alloc(12);
    validResp.writeUInt16BE(0x4242, 0);
    validResp.writeUInt16BE(0x8180, 2); // QR=1

    assert.equal(
      isMatchingDnsUdpResponse(validResp, 0x4242, { address: '1.1.1.1', port: 53 }, '1.1.1.1', 53),
      true
    );
    // Wrong TXID
    assert.equal(
      isMatchingDnsUdpResponse(validResp, 0x9999, { address: '1.1.1.1', port: 53 }, '1.1.1.1', 53),
      false
    );
    // Wrong source IP
    assert.equal(
      isMatchingDnsUdpResponse(validResp, 0x4242, { address: '2.2.2.2', port: 53 }, '1.1.1.1', 53),
      false
    );
    // Wrong source port
    assert.equal(
      isMatchingDnsUdpResponse(validResp, 0x4242, { address: '1.1.1.1', port: 5353 }, '1.1.1.1', 53),
      false
    );
    // QR=0 (query packet, not a response)
    const queryPacket = Buffer.alloc(12);
    queryPacket.writeUInt16BE(0x4242, 0);
    queryPacket.writeUInt16BE(0x0100, 2);
    assert.equal(
      isMatchingDnsUdpResponse(queryPacket, 0x4242, { address: '1.1.1.1', port: 53 }, '1.1.1.1', 53),
      false
    );
  });

  it('rejects invalid hosts, ports, and resolvers in scanDnssecTarget', async () => {
    const badHost = await scanDnssecTarget('-invalid', 53);
    assert.equal(badHost.success, false);
    assert.match(badHost.error || '', /Invalid domain name or port/);

    const badPort = await scanDnssecTarget('example.com', 70000);
    assert.equal(badPort.success, false);
    assert.match(badPort.error || '', /Invalid domain name or port/);

    const badResolver = await scanDnssecTarget('example.com', 53, '-badresolver');
    assert.equal(badResolver.success, false);
    assert.match(badResolver.error || '', /Invalid DNS resolver/);
  });
});

describe('Scanner Input Rejection & Buffer Overflow DoS Guards', () => {
  it('rejects invalid host/port in scanTarget without attempting fallback', async () => {
    const res1 = await scanTarget('-servername', 443);
    assert.equal(res1.success, false);
    assert.match(res1.error || '', /Invalid host or port/);

    const res2 = await scanTarget('example.com', 99999);
    assert.equal(res2.success, false);
    assert.match(res2.error || '', /Invalid host or port/);
  });

  it('aborts FTPS STARTTLS when server floods unbounded data', async () => {
    const { server, port } = await startLocalTcpServer((socket) => {
      socket.write('220-' + 'A'.repeat(20_000));
    });
    try {
      await assert.rejects(
        () => openFtpStartTlsSocket('127.0.0.1', port, 2000),
        /exceeded maximum buffer size/
      );
    } finally {
      server.close();
    }
  });

  it('aborts SMTP STARTTLS when server floods unbounded data', async () => {
    const { server, port } = await startLocalTcpServer((socket) => {
      socket.write('220-' + 'B'.repeat(20_000));
    });
    try {
      await assert.rejects(
        () => openSmtpStartTlsSocket('127.0.0.1', port, 2000),
        /exceeded maximum buffer size/
      );
    } finally {
      server.close();
    }
  });

  it('aborts SSH scan when server floods unbounded pre-banner bytes', async () => {
    const { server, port } = await startLocalTcpServer((socket) => {
      socket.write('X'.repeat(10_000));
    });
    try {
      const result = await scanSshTarget('127.0.0.1', port, 2000);
      assert.equal(result.success, false);
      assert.match(result.error || '', /exceeded maximum allowed size/);
    } finally {
      server.close();
    }
  });

  it('rejects invalid SSH host/port immediately', async () => {
    const result = await scanSshTarget('-evil-host', 22, 1000);
    assert.equal(result.success, false);
    assert.match(result.error || '', /Invalid SSH host or port/);
  });
});

describe('CNSA Policy Edge Cases', () => {
  it('does not false-positive LMS on unrelated algorithm names', () => {
    assert.equal(evaluateCertificateKey('LMS').level, 'CNSA_2_0');
    assert.equal(evaluateCertificateKey('HSS-LMS').level, 'CNSA_2_0');
    assert.equal(evaluateCertificateKey('realms-rsa-2048').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateSignature('realms-sha256').level, 'NON_COMPLIANT');
    assert.equal(evaluateSshHostKey('ssh-realms-v1').level, 'NON_COMPLIANT');
  });

  it('flags expired TLS certificates as NON_COMPLIANT in assessCnsaCompliance', () => {
    const assessment = assessCnsaCompliance({
      tlsVersion: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'SecP384r1MLKEM1024',
      nowMs: Date.parse('2026-12-01T00:00:00Z'),
      certificates: [
        {
          subject: 'CN=expired.gov',
          publicKeyAlgorithm: 'ML-DSA-87',
          signatureAlgorithm: 'ML-DSA-87',
          validTo: 'Nov 01 00:00:00 2026 GMT'
        }
      ]
    });

    assert.equal(assessment.overallLevel, 'NON_COMPLIANT');
    assert.ok(assessment.disallowedAlgorithms.some((a) => a.includes('Expired Certificate')));
  });
});
