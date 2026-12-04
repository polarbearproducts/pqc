import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDnsQuery,
  buildDnssecScanResult,
  encodeDnsName,
  extractRsaKeyBits,
  parseDnsResponse
} from './dnssecScanner.ts';
import {
  assessDnssecCnsaCompliance,
  evaluateDnssecAlgorithm,
  evaluateDnssecDigest
} from './cnsa.ts';

function buildMockDnsResponse(
  domain: string,
  answers: Array<{ rrType: number; rdata: Buffer }>,
  authenticatedData = true
): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x1234, 0);
  // QR=1 (0x8000), RD=1 (0x0100), RA=1 (0x0080), AD (0x0020)
  header.writeUInt16BE(0x8180 | (authenticatedData ? 0x0020 : 0), 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(answers.length, 6); // ANCOUNT
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  const qname = encodeDnsName(domain);
  const qtail = Buffer.alloc(4);
  qtail.writeUInt16BE(48, 0);
  qtail.writeUInt16BE(1, 2);

  const answerBufs = answers.map(({ rrType, rdata }) => {
    // Compression pointer back to QNAME at offset 12 (0xC00C)
    const namePtr = Buffer.from([0xc0, 0x0c]);
    const rrHeader = Buffer.alloc(10);
    rrHeader.writeUInt16BE(rrType, 0);
    rrHeader.writeUInt16BE(1, 2); // IN
    rrHeader.writeUInt32BE(300, 4); // TTL
    rrHeader.writeUInt16BE(rdata.length, 8);
    return Buffer.concat([namePtr, rrHeader, rdata]);
  });

  return Buffer.concat([header, qname, qtail, ...answerBufs]);
}

describe('DNSSEC Wire Scanner & CNSA Rules', () => {
  it('builds a valid EDNS0 DO=1 DNS query packet', () => {
    const query = buildDnsQuery('cloudflare.com', 48, 0xabcd);
    assert.equal(query.readUInt16BE(0), 0xabcd);
    assert.equal(query.readUInt16BE(4), 1); // QDCOUNT = 1
    assert.equal(query.readUInt16BE(10), 1); // ARCOUNT = 1 (OPT)
    // Last 11 bytes are EDNS0 OPT with DO=1 (0x8000)
    const opt = query.subarray(query.length - 11);
    assert.equal(opt.readUInt16BE(1), 41); // OPT
    assert.equal(opt.readUInt16BE(7), 0x8000); // DO=1
  });

  it('extracts RFC 3110 RSA modulus bit lengths accurately', () => {
    // 1-byte exponent length (3 bytes for 65537) + 256-byte modulus (2048-bit)
    const rsa2048 = Buffer.concat([Buffer.from([3, 0x01, 0x00, 0x01]), Buffer.alloc(256, 0xab)]);
    assert.equal(extractRsaKeyBits(rsa2048), 2048);

    // 1-byte exponent length + 384-byte modulus (3072-bit)
    const rsa3072 = Buffer.concat([Buffer.from([3, 0x01, 0x00, 0x01]), Buffer.alloc(384, 0xcd)]);
    assert.equal(extractRsaKeyBits(rsa3072), 3072);

    // 1-byte exponent length + 512-byte modulus (4096-bit)
    const rsa4096 = Buffer.concat([Buffer.from([3, 0x01, 0x00, 0x01]), Buffer.alloc(512, 0xef)]);
    assert.equal(extractRsaKeyBits(rsa4096), 4096);
  });

  it('parses DNSKEY, DS, and RRSIG records from wire-format responses', () => {
    // DNSKEY: KSK (257), proto 3, alg 14 (ECDSAP384SHA384)
    const dnskeyRdata = Buffer.concat([Buffer.from([0x01, 0x01, 0x03, 14]), Buffer.alloc(96, 0x11)]);
    // DS: keyTag 12345, alg 14, digestType 4 (SHA-384)
    const dsRdata = Buffer.concat([Buffer.from([0x30, 0x39, 14, 4]), Buffer.alloc(48, 0x22)]);
    // RRSIG covering DNSKEY (48), alg 14, valid future expiration
    const rrsigHeader = Buffer.alloc(18);
    rrsigHeader.writeUInt16BE(48, 0); // typeCovered = DNSKEY
    rrsigHeader[2] = 14; // ECDSAP384SHA384
    rrsigHeader[3] = 2; // labels
    rrsigHeader.writeUInt32BE(300, 4); // origTTL
    rrsigHeader.writeUInt32BE(Math.floor(Date.now() / 1000) + 86400, 8); // expiration (+1d)
    rrsigHeader.writeUInt32BE(Math.floor(Date.now() / 1000) - 86400, 12); // inception (-1d)
    rrsigHeader.writeUInt16BE(12345, 16); // keyTag
    const rrsigRdata = Buffer.concat([rrsigHeader, encodeDnsName('secure.gov'), Buffer.alloc(96, 0x33)]);

    const dnskeyPacket = buildMockDnsResponse('secure.gov', [
      { rrType: 48, rdata: dnskeyRdata },
      { rrType: 46, rdata: rrsigRdata }
    ]);
    const dsPacket = buildMockDnsResponse('secure.gov', [{ rrType: 43, rdata: dsRdata }]);

    const parsedKey = parseDnsResponse(dnskeyPacket);
    const parsedDs = parseDnsResponse(dsPacket);

    assert.equal(parsedKey.authenticatedData, true);
    assert.equal(parsedKey.dnskeys.length, 1);
    assert.equal(parsedKey.dnskeys[0].role, 'KSK');
    assert.equal(parsedKey.dnskeys[0].algorithmName, 'ECDSAP384SHA384');
    assert.equal(parsedKey.dnskeys[0].keyBits, 384);
    assert.equal(parsedKey.rrsigs.length, 1);
    assert.equal(parsedKey.rrsigs[0].expired, false);

    assert.equal(parsedDs.dsRecords.length, 1);
    assert.equal(parsedDs.dsRecords[0].digestName, 'SHA-384');

    const result = buildDnssecScanResult(
      'secure.gov',
      53,
      '1.1.1.1:53',
      'udp',
      parsedKey,
      parsedDs
    );
    assert.equal(result.success, true);
    assert.equal(result.protocol, 'dnssec');
    assert.equal(result.dnssec?.signed, true);
    assert.equal(result.cnsa?.overallLevel, 'CNSA_1_0');
    assert.equal(result.cnsa?.disallowedAlgorithms.length, 0);
  });

  it('evaluates DNSSEC algorithms and digests against CNSA 1.0 / 2.0', () => {
    assert.equal(evaluateDnssecAlgorithm(14).level, 'CNSA_1_0'); // ECDSAP384SHA384
    assert.equal(evaluateDnssecAlgorithm(10, 'dnskey', 4096).level, 'CNSA_1_0'); // RSASHA512 4096
    assert.equal(evaluateDnssecAlgorithm(10, 'dnskey', 2048).level, 'NON_COMPLIANT'); // RSASHA512 2048
    assert.equal(evaluateDnssecAlgorithm(13).level, 'NON_COMPLIANT'); // ECDSAP256SHA256
    assert.equal(evaluateDnssecAlgorithm(15).level, 'NON_COMPLIANT'); // ED25519
    assert.equal(evaluateDnssecAlgorithm(8).level, 'NON_COMPLIANT'); // RSASHA256
    assert.equal(evaluateDnssecAlgorithm(3).level, 'NON_COMPLIANT'); // DSA
    assert.equal(evaluateDnssecAlgorithm(5).level, 'NON_COMPLIANT'); // RSASHA1

    assert.equal(evaluateDnssecDigest(4).level, 'CNSA_2_0'); // SHA-384
    assert.equal(evaluateDnssecDigest(2).level, 'NON_COMPLIANT'); // SHA-256
    assert.equal(evaluateDnssecDigest(1).level, 'NON_COMPLIANT'); // SHA-1

    const unsigned = assessDnssecCnsaCompliance({
      signed: false,
      dnskeys: [],
      dsRecords: [],
      rrsigs: []
    });
    assert.equal(unsigned.overallLevel, 'NON_COMPLIANT');
    assert.deepEqual(unsigned.disallowedAlgorithms, ['Unsigned Zone']);
  });
});
