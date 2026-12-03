import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildSshScanResult, parseSshKexInitPayload } from './sshScanner.ts';
import {
  assessSshCnsaCompliance,
  evaluateSshCipher,
  evaluateSshHostKey,
  evaluateSshKex,
  evaluateSshMac
} from './cnsa.ts';

function buildKexInitPayload(lists: string[][]): Buffer {
  const parts: Buffer[] = [Buffer.from([20]), Buffer.alloc(16, 0xaa)];
  for (const list of lists) {
    const str = Buffer.from(list.join(','), 'ascii');
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(str.length, 0);
    parts.push(lenBuf, str);
  }
  // Remaining 4 empty name-lists (languages + first_kex_packet_follows + reserved)
  parts.push(Buffer.alloc(13, 0));
  return Buffer.concat(parts);
}

function wrapSshPacket(payload: Buffer): Buffer {
  const paddingLength = 8;
  const packetLength = 1 + payload.length + paddingLength;
  const header = Buffer.alloc(5);
  header.writeUInt32BE(packetLength, 0);
  header[4] = paddingLength;
  return Buffer.concat([header, payload, Buffer.alloc(paddingLength, 0)]);
}

describe('SSH-2 KEXINIT Scanner & CNSA Rules', () => {
  it('parses RFC 4253 SSH_MSG_KEXINIT payload cleanly', () => {
    const payload = buildKexInitPayload([
      ['mlkem768x25519-sha256', 'ecdh-sha2-nistp384', 'ext-info-s'],
      ['ecdsa-sha2-nistp384', 'ssh-ed25519', 'ssh-dss'],
      ['aes256-gcm@openssh.com', 'chacha20-poly1305@openssh.com'],
      ['aes256-gcm@openssh.com'],
      ['hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256'],
      ['hmac-sha2-512-etm@openssh.com']
    ]);

    const parsed = parseSshKexInitPayload(payload);
    assert.deepEqual(parsed.kexAlgorithms, ['mlkem768x25519-sha256', 'ecdh-sha2-nistp384', 'ext-info-s']);
    assert.deepEqual(parsed.hostKeyAlgorithms, ['ecdsa-sha2-nistp384', 'ssh-ed25519', 'ssh-dss']);
    assert.deepEqual(parsed.ciphersServerToClient, ['aes256-gcm@openssh.com']);
    assert.deepEqual(parsed.macsServerToClient, ['hmac-sha2-512-etm@openssh.com']);
  });

  it('evaluates SSH KEX, host keys, ciphers, and MACs against CNSA 1.0 / 2.0', () => {
    assert.equal(evaluateSshKex('mlkem1024nistp384-sha384').level, 'CNSA_2_0');
    assert.equal(evaluateSshKex('ecdh-sha2-nistp384').level, 'CNSA_1_0');
    assert.equal(evaluateSshKex('diffie-hellman-group16-sha512').level, 'CNSA_1_0');
    assert.equal(evaluateSshKex('mlkem768x25519-sha256').level, 'NON_COMPLIANT');
    assert.equal(evaluateSshKex('curve25519-sha256').level, 'NON_COMPLIANT');
    assert.equal(evaluateSshKex('diffie-hellman-group14-sha256').level, 'NON_COMPLIANT');

    assert.equal(evaluateSshHostKey('ssh-mldsa87').level, 'CNSA_2_0');
    assert.equal(evaluateSshHostKey('ecdsa-sha2-nistp384').level, 'CNSA_1_0');
    assert.equal(evaluateSshHostKey('rsa-sha2-512').level, 'CNSA_1_0');
    assert.equal(evaluateSshHostKey('ssh-ed25519').level, 'NON_COMPLIANT');
    assert.equal(evaluateSshHostKey('ssh-dss').level, 'NON_COMPLIANT');

    assert.equal(evaluateSshCipher('aes256-gcm@openssh.com').level, 'CNSA_2_0');
    assert.equal(evaluateSshCipher('chacha20-poly1305@openssh.com').level, 'NON_COMPLIANT');
    assert.equal(evaluateSshMac('hmac-sha2-512-etm@openssh.com').level, 'CNSA_2_0');
    assert.equal(evaluateSshMac('hmac-sha1').level, 'NON_COMPLIANT');

    const cnsa1 = assessSshCnsaCompliance({
      kexAlgorithms: ['ecdh-sha2-nistp384', 'diffie-hellman-group16-sha512', 'ext-info-s'],
      hostKeyAlgorithms: ['ecdsa-sha2-nistp384'],
      ciphers: ['aes256-gcm@openssh.com'],
      macs: ['hmac-sha2-512-etm@openssh.com']
    });
    assert.equal(cnsa1.overallLevel, 'CNSA_1_0');
    assert.equal(cnsa1.disallowedAlgorithms.length, 0);
  });

  it('builds a full SSH ScanResult with PQC hybrid status and CNSA findings', () => {
    const payload = buildKexInitPayload([
      ['mlkem768x25519-sha256', 'ecdh-sha2-nistp384', 'curve25519-sha256', 'ext-info-s'],
      ['ecdsa-sha2-nistp384', 'ssh-ed25519'],
      ['aes256-gcm@openssh.com'],
      ['aes256-gcm@openssh.com'],
      ['hmac-sha2-512-etm@openssh.com'],
      ['hmac-sha2-512-etm@openssh.com']
    ]);

    const result = buildSshScanResult('bastion.corp.local', 22, 'SSH-2.0-OpenSSH_9.9_Mock', payload);
    assert.equal(result.success, true);
    assert.equal(result.protocol, 'ssh');
    assert.equal(result.tlsVersion, 'SSH-2.0-OpenSSH_9.9_Mock');
    assert.equal(result.isPqcKeyExchange, true);
    assert.equal(result.isHybrid, true);
    assert.equal(result.cnsa?.overallLevel, 'NON_COMPLIANT');
    assert.ok(result.cnsa?.disallowedAlgorithms.includes('ssh-ed25519'));
    assert.ok(result.cnsa?.disallowedAlgorithms.includes('curve25519-sha256'));
  });
});
