import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildOpenSSLArgs } from './scanner.ts';
import { normalizeTargetInput, parseTargetsCsv } from './batch.ts';

describe('SMTP / SMTPS Scanner & Batch Parsing', () => {
  it('builds OpenSSL s_client args with -starttls smtp for SMTP STARTTLS', () => {
    const startTlsArgs = buildOpenSSLArgs('smtp.gmail.com', 587, ['-verify', '5'], 'smtp');
    assert.deepEqual(startTlsArgs, [
      '-connect',
      'smtp.gmail.com:587',
      '-servername',
      'smtp.gmail.com',
      '-starttls',
      'smtp',
      '-verify',
      '5'
    ]);

    const implicitArgs = buildOpenSSLArgs('smtp.gmail.com', 465, ['-verify', '5']);
    assert.deepEqual(implicitArgs, [
      '-connect',
      'smtp.gmail.com:465',
      '-servername',
      'smtp.gmail.com',
      '-verify',
      '5'
    ]);
  });

  it('parses smtp:// and smtps:// URIs and CSV rows with default ports 587 and 465', () => {
    assert.deepEqual(normalizeTargetInput('smtp://mail.example.com'), {
      host: 'mail.example.com',
      port: 587,
      protocol: 'smtp'
    });
    assert.deepEqual(normalizeTargetInput('smtps://mail.example.com'), {
      host: 'mail.example.com',
      port: 465,
      protocol: 'smtps'
    });

    const csv = [
      'location,port,protocol,label',
      'smtp.gmail.com,,smtp,Submission Default',
      'smtp.gmail.com,,smtps,Implicit Default',
      'mx.corp.local,25,smtp,MX Relay'
    ].join('\n');

    const targets = parseTargetsCsv(csv);
    assert.equal(targets.length, 3);
    assert.deepEqual(targets[0], { host: 'smtp.gmail.com', port: 587, protocol: 'smtp', label: 'Submission Default' });
    assert.deepEqual(targets[1], { host: 'smtp.gmail.com', port: 465, protocol: 'smtps', label: 'Implicit Default' });
    assert.deepEqual(targets[2], { host: 'mx.corp.local', port: 25, protocol: 'smtp', label: 'MX Relay' });
  });
});
