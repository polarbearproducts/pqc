import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  exportResultsToCsv,
  exportResultsToJson,
  normalizeTargetInput,
  parseMultiSiteInput,
  parseTargetsCsv,
  summarizeBatchResults
} from './batch.ts';
import { buildNoEncryptionResult, isPlaintextOpenSSLOutput, type ScanResult } from './scanner.ts';

describe('Batch CSV Parser & Report Exporter', () => {
  it('normalizes URLs, host:port, and bare hostnames', () => {
    assert.deepEqual(normalizeTargetInput('https://cloudflare.com/path'), { host: 'cloudflare.com', port: 443 });
    assert.deepEqual(normalizeTargetInput('https://internal.corp:8443/app'), { host: 'internal.corp', port: 8443 });
    assert.deepEqual(normalizeTargetInput('10.0.0.5:8080'), { host: '10.0.0.5', port: 8080 });
    assert.deepEqual(normalizeTargetInput('example.com'), { host: 'example.com', port: 443 });
    assert.equal(normalizeTargetInput('# comment'), null);
  });

  it('parses CSV files with headers, ports, labels, and deduplicates entries', () => {
    const csv = [
      'location,port,label',
      'cloudflare.com,443,Edge',
      'https://internal.corp/login,8443,"Internal, Portal"',
      'cloudflare.com,443,Duplicate',
      'github.com,,Default Port'
    ].join('\n');

    const targets = parseTargetsCsv(csv);
    assert.equal(targets.length, 3);
    assert.deepEqual(targets[0], { host: 'cloudflare.com', port: 443, label: 'Edge' });
    assert.deepEqual(targets[1], { host: 'internal.corp', port: 8443, label: 'Internal, Portal' });
    assert.deepEqual(targets[2], { host: 'github.com', port: 443, label: 'Default Port' });
  });

  it('parses multi-site comma and newline separated inputs', () => {
    const input = 'cloudflare.com, google.com:443\ninternal.local:8080; cloudflare.com';
    const targets = parseMultiSiteInput(input);
    assert.deepEqual(targets, [
      { host: 'cloudflare.com', port: 443 },
      { host: 'google.com', port: 443 },
      { host: 'internal.local', port: 8080 }
    ]);
  });

  it('summarizes and exports scan results to JSON and CSV', () => {
    const sampleResults: ScanResult[] = [
      {
        host: 'cloudflare.com',
        port: 443,
        success: true,
        tlsVersion: 'TLSv1.3',
        cipher: 'TLS_AES_256_GCM_SHA384',
        keyExchangeGroup: 'X25519MLKEM768',
        isPqcKeyExchange: true,
        isPqcCertificate: false,
        isQuantumReady: false,
        isHybrid: true,
        certificates: [
          {
            subject: 'CN=cloudflare.com',
            issuer: 'CN=WE1',
            publicKeyAlgorithm: 'EC, (prime256v1)',
            signatureAlgorithm: 'ecdsa-with-SHA256',
            validFrom: '2026-01-01',
            validTo: '2026-12-31',
            isPqc: false
          }
        ],
        protocolSupport: [
          { version: 'TLSv1.3', status: 'supported', cnsaLevel: 'CNSA_2_0' },
          { version: 'TLSv1.2', status: 'supported', cnsaLevel: 'CNSA_1_0' }
        ],
        groupSupport: [
          { group: 'X25519MLKEM768', category: 'pqc_other', status: 'supported', cnsaLevel: 'NON_COMPLIANT' }
        ],
        cnsa: {
          overallLevel: 'NON_COMPLIANT',
          summary: 'Non-CNSA algorithms found',
          findings: [],
          disallowedAlgorithms: ['X25519MLKEM768', 'EC, (prime256v1)']
        }
      },
      {
        host: 'unreachable.local',
        port: 8443,
        success: false,
        error: 'Connection timed out',
        isPqcKeyExchange: false,
        isPqcCertificate: false,
        isQuantumReady: false,
        isHybrid: false,
        certificates: []
      }
    ];

    const summary = summarizeBatchResults(sampleResults);
    assert.equal(summary.total, 2);
    assert.equal(summary.succeeded, 1);
    assert.equal(summary.failed, 1);
    assert.equal(summary.hybrid, 1);
    assert.equal(summary.cnsaNonCompliant, 1);

    const jsonStr = exportResultsToJson(sampleResults);
    const parsedJson = JSON.parse(jsonStr);
    assert.equal(parsedJson.summary.total, 2);
    assert.equal(parsedJson.results.length, 2);

    const csvStr = exportResultsToCsv(sampleResults);
    const csvLines = csvStr.split('\n');
    assert.equal(csvLines.length, 3);
    assert.ok(csvLines[0].startsWith('host,port,status,pqc_readiness,cnsa_level,'));
    assert.ok(csvLines[1].includes('cloudflare.com,443,OK,PQC_HYBRID,NON_COMPLIANT'));
    assert.ok(csvLines[1].includes('"EC, (prime256v1)"'));
    assert.ok(csvLines[2].includes('unreachable.local,8443,FAILED,ERROR'));
  });

  it('detects plaintext (no encryption) endpoints and exports NO_ENCRYPTION', () => {
    // Plaintext HTTP port (e.g. localhost:4321) returns CONNECTED + Cipher is (NONE) + wrong version number
    assert.equal(
      isPlaintextOpenSSLOutput(
        'CONNECTED(00000006)\nNew, (NONE), Cipher is (NONE)\n',
        'error:0A00010B:SSL routines::wrong version number'
      ),
      true
    );

    // Valid TLS handshake is NOT plaintext
    assert.equal(
      isPlaintextOpenSSLOutput('CONNECTED(00000006)\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n', ''),
      false
    );

    // Refused connection is a network error, NOT plaintext
    assert.equal(
      isPlaintextOpenSSLOutput('', 'connect:errno=61\nConnection refused'),
      false
    );

    const noEnc = buildNoEncryptionResult('localhost', 4321, 'tls');
    assert.equal(noEnc.success, true);
    assert.equal(noEnc.isEncrypted, false);
    assert.equal(noEnc.cnsa?.overallLevel, 'NON_COMPLIANT');

    const summary = summarizeBatchResults([noEnc]);
    assert.equal(summary.noEncryption, 1);
    assert.equal(summary.classicOnly, 0);

    const csv = exportResultsToCsv([noEnc]);
    assert.ok(csv.includes('localhost,4321,OK,NO_ENCRYPTION,NON_COMPLIANT'));
  });
});
