import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  assessCnsaCompliance,
  evaluateCertificateKey,
  evaluateCertificateSignature,
  evaluateCipherSuite,
  evaluateKeyExchange,
  evaluateProtocol
} from './cnsa.ts';

describe('CNSA 1.0 / 2.0 Rule Engine', () => {
  it('evaluates TLS protocols correctly', () => {
    assert.equal(evaluateProtocol('TLSv1.3').level, 'CNSA_2_0');
    assert.equal(evaluateProtocol('TLSv1.2').level, 'CNSA_1_0');
    assert.equal(evaluateProtocol('TLSv1.1').level, 'NON_COMPLIANT');
    assert.equal(evaluateProtocol('TLSv1.0').level, 'NON_COMPLIANT');
  });

  it('evaluates key exchange groups against CNSA 2.0, CNSA 1.0, and disallowed lists', () => {
    // CNSA 2.0
    assert.equal(evaluateKeyExchange('ML-KEM-1024').level, 'CNSA_2_0');
    assert.equal(evaluateKeyExchange('SecP384r1MLKEM1024').level, 'CNSA_2_0');

    // Non-CNSA PQC (below 1024 or non-CNSA curve)
    assert.equal(evaluateKeyExchange('X25519MLKEM768').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('ML-KEM-768').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('X25519MLKEM1024').level, 'NON_COMPLIANT');

    // CNSA 1.0
    assert.equal(evaluateKeyExchange('secp384r1').level, 'CNSA_1_0');
    assert.equal(evaluateKeyExchange('ECDH, P-521, 521 bits').level, 'CNSA_1_0');
    assert.equal(evaluateKeyExchange('ffdhe3072').level, 'CNSA_1_0');
    assert.equal(evaluateKeyExchange('DH, 4096 bits').level, 'CNSA_1_0');

    // Explicitly disallowed
    assert.equal(evaluateKeyExchange('X25519').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('prime256v1').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('ECDH, P-256, 256 bits').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('ffdhe2048').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('DH, 2048 bits').level, 'NON_COMPLIANT');
    assert.equal(evaluateKeyExchange('BLS12-381').level, 'NON_COMPLIANT');
  });

  it('evaluates cipher suites for AES-256-GCM + SHA-384/512', () => {
    assert.equal(evaluateCipherSuite('TLS_AES_256_GCM_SHA384').level, 'CNSA_2_0');
    assert.equal(evaluateCipherSuite('ECDHE-ECDSA-AES256-GCM-SHA384').level, 'CNSA_2_0');
    assert.equal(evaluateCipherSuite('TLS_AES_128_GCM_SHA256').level, 'NON_COMPLIANT');
    assert.equal(evaluateCipherSuite('TLS_CHACHA20_POLY1305_SHA256').level, 'NON_COMPLIANT');
  });

  it('evaluates certificate public keys (DSA, EdDSA, curves, RSA sizes, ML-DSA-87)', () => {
    assert.equal(evaluateCertificateKey('ML-DSA-87').level, 'CNSA_2_0');
    assert.equal(evaluateCertificateKey('LMS').level, 'CNSA_2_0');
    assert.equal(evaluateCertificateKey('XMSS').level, 'CNSA_2_0');

    assert.equal(evaluateCertificateKey('ML-DSA-65').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateKey('EC, (secp384r1)').level, 'CNSA_1_0');
    assert.equal(evaluateCertificateKey('EC, (secp521r1)').level, 'CNSA_1_0');
    assert.equal(evaluateCertificateKey('EC, (prime256v1)').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateKey('rsaEncryption, 4096 (bit)').level, 'CNSA_1_0');
    assert.equal(evaluateCertificateKey('rsaEncryption, 3072 (bit)').level, 'CNSA_1_0');
    assert.equal(evaluateCertificateKey('rsaEncryption, 2048 (bit)').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateKey('ED25519').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateKey('dsaEncryption, 2048 (bit)').level, 'NON_COMPLIANT');
  });

  it('evaluates certificate signatures', () => {
    assert.equal(evaluateCertificateSignature('ML-DSA-87').level, 'CNSA_2_0');
    assert.equal(evaluateCertificateSignature('ecdsa-with-SHA384').level, 'CNSA_1_0');
    assert.equal(evaluateCertificateSignature('sha384WithRSAEncryption').level, 'CNSA_1_0');
    assert.equal(evaluateCertificateSignature('ecdsa-with-SHA256').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateSignature('sha256WithRSAEncryption').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateSignature('ED25519').level, 'NON_COMPLIANT');
    assert.equal(evaluateCertificateSignature('dsa-with-SHA256').level, 'NON_COMPLIANT');
  });

  it('computes overall CNSA assessment accurately', () => {
    const cnsa2 = assessCnsaCompliance({
      tlsVersion: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'SecP384r1MLKEM1024',
      certificates: [
        {
          subject: 'CN=quantum.gov',
          publicKeyAlgorithm: 'ML-DSA-87',
          signatureAlgorithm: 'ML-DSA-87'
        }
      ]
    });
    assert.equal(cnsa2.overallLevel, 'CNSA_2_0');
    assert.equal(cnsa2.disallowedAlgorithms.length, 0);

    const cnsa1 = assessCnsaCompliance({
      tlsVersion: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'secp384r1',
      certificates: [
        {
          subject: 'CN=classic.gov',
          publicKeyAlgorithm: 'EC, (secp384r1)',
          signatureAlgorithm: 'ecdsa-with-SHA384'
        }
      ]
    });
    assert.equal(cnsa1.overallLevel, 'CNSA_1_0');
    assert.equal(cnsa1.disallowedAlgorithms.length, 0);

    const nonCompliant = assessCnsaCompliance({
      tlsVersion: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'X25519MLKEM768',
      certificates: [
        {
          subject: 'CN=cloudflare.com',
          publicKeyAlgorithm: 'EC, (prime256v1)',
          signatureAlgorithm: 'ecdsa-with-SHA256'
        }
      ]
    });
    assert.equal(nonCompliant.overallLevel, 'NON_COMPLIANT');
    assert.deepEqual(nonCompliant.disallowedAlgorithms, [
      'X25519MLKEM768',
      'EC, (prime256v1)',
      'ecdsa-with-SHA256'
    ]);
  });

  it('flags legacy fallback protocols and non-CNSA groups when enumerated', () => {
    const assessment = assessCnsaCompliance({
      tlsVersion: 'TLSv1.3',
      cipher: 'TLS_AES_256_GCM_SHA384',
      keyExchangeGroup: 'SecP384r1MLKEM1024',
      supportedProtocols: ['TLSv1.3', 'TLSv1.2', 'TLSv1.0'],
      supportedGroups: ['SecP384r1MLKEM1024', 'secp384r1', 'X25519', 'prime256v1'],
      certificates: [
        {
          subject: 'CN=mixed.gov',
          publicKeyAlgorithm: 'ML-DSA-87',
          signatureAlgorithm: 'ML-DSA-87'
        }
      ]
    });

    assert.equal(assessment.overallLevel, 'NON_COMPLIANT');
    assert.deepEqual(assessment.disallowedAlgorithms, ['TLSv1.0', 'X25519', 'prime256v1']);
  });
});
