import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildOpenSSLArgs } from './scanner.ts';
import { normalizeTargetInput, parseTargetsCsv } from './batch.ts';

describe('FTPS Scanner & Batch Parsing', () => {
  it('builds OpenSSL s_client args with -starttls ftp for Explicit FTPS', () => {
    const explicitArgs = buildOpenSSLArgs('ftp.corp.local', 21, ['-verify', '5'], 'ftp');
    assert.deepEqual(explicitArgs, [
      '-connect',
      'ftp.corp.local:21',
      '-servername',
      'ftp.corp.local',
      '-starttls',
      'ftp',
      '-verify',
      '5'
    ]);

    const implicitArgs = buildOpenSSLArgs('ftp.corp.local', 990, ['-verify', '5']);
    assert.deepEqual(implicitArgs, [
      '-connect',
      'ftp.corp.local:990',
      '-servername',
      'ftp.corp.local',
      '-verify',
      '5'
    ]);
  });

  it('parses ftps:// URIs and CSV rows with default ports 21 and 990', () => {
    assert.deepEqual(normalizeTargetInput('ftps://ftp.example.com'), {
      host: 'ftp.example.com',
      port: 21,
      protocol: 'ftps'
    });
    assert.deepEqual(normalizeTargetInput('ftps-implicit://ftp.example.com'), {
      host: 'ftp.example.com',
      port: 990,
      protocol: 'ftps-implicit'
    });

    const csv = [
      'location,port,protocol,label',
      'test.rebex.net,,ftps,Explicit Default',
      'secure-ftp.corp.local,,ftps-implicit,Implicit Default',
      'custom-ftp.corp.local,2121,ftps,Custom Explicit'
    ].join('\n');

    const targets = parseTargetsCsv(csv);
    assert.equal(targets.length, 3);
    assert.deepEqual(targets[0], { host: 'test.rebex.net', port: 21, protocol: 'ftps', label: 'Explicit Default' });
    assert.deepEqual(targets[1], {
      host: 'secure-ftp.corp.local',
      port: 990,
      protocol: 'ftps-implicit',
      label: 'Implicit Default'
    });
    assert.deepEqual(targets[2], {
      host: 'custom-ftp.corp.local',
      port: 2121,
      protocol: 'ftps',
      label: 'Custom Explicit'
    });
  });
});
