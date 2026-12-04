/**
 * Local Mock DNSSEC Responder (UDP 127.0.0.1:15353)
 *
 * Test domains served:
 *   - cnsa1.test.local    -> ECDSAP384SHA384 (Alg 14) + DS SHA-384 (Type 4) + valid RRSIG  [CNSA 1.0]
 *   - rsa4096.test.local  -> RSASHA512 4096-bit (Alg 10) + DS SHA-384 (Type 4) + valid RRSIG [CNSA 1.0]
 *   - expired.test.local  -> ECDSAP384SHA384 + DS SHA-384 + EXPIRED RRSIG                  [NON-CNSA]
 *   - unsigned.test.local -> No DNSKEY / DS records                                        [NON-CNSA]
 *   - (any other domain)  -> Defaults to cnsa1.test.local profile
 */
import dgram from 'node:dgram';
import { computeDnskeyTag, decodeDnsName, encodeDnsName } from '../src/lib/dnssecScanner.ts';

const HOST = process.env.MOCK_DNS_HOST || '127.0.0.1';
const PORT = Number(process.env.MOCK_DNS_PORT || 15353);

const RR_TYPE_DS = 43;
const RR_TYPE_RRSIG = 46;
const RR_TYPE_DNSKEY = 48;

function makeDnskeyRdata(flags: number, algId: number, pubKey: Buffer): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(flags, 0);
  header[2] = 3; // protocol
  header[3] = algId;
  return Buffer.concat([header, pubKey]);
}

function makeDsRdata(keyTag: number, algId: number, digestType: number): Buffer {
  const header = Buffer.alloc(4);
  header.writeUInt16BE(keyTag, 0);
  header[2] = algId;
  header[3] = digestType;
  const digestLen = digestType === 4 ? 48 : 32;
  return Buffer.concat([header, Buffer.alloc(digestLen, 0xab)]);
}

function makeRrsigRdata(
  typeCovered: number,
  algId: number,
  keyTag: number,
  signer: string,
  expired = false
): Buffer {
  const nowSec = Math.floor(Date.now() / 1000);
  const inception = expired ? nowSec - 86400 * 60 : nowSec - 86400;
  const expiration = expired ? nowSec - 86400 * 5 : nowSec + 86400 * 30;

  const header = Buffer.alloc(18);
  header.writeUInt16BE(typeCovered, 0);
  header[2] = algId;
  header[3] = signer.split('.').filter(Boolean).length;
  header.writeUInt32BE(300, 4); // origTTL
  header.writeUInt32BE(expiration, 8);
  header.writeUInt32BE(inception, 12);
  header.writeUInt16BE(keyTag, 16);

  return Buffer.concat([header, encodeDnsName(signer), Buffer.alloc(96, 0xcd)]);
}

function buildAnswerRecord(rrType: number, rdata: Buffer): Buffer {
  // Pointer to QNAME at offset 12 (0xC00C)
  const namePtr = Buffer.from([0xc0, 0x0c]);
  const rrHeader = Buffer.alloc(10);
  rrHeader.writeUInt16BE(rrType, 0);
  rrHeader.writeUInt16BE(1, 2); // IN
  rrHeader.writeUInt32BE(300, 4); // TTL
  rrHeader.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([namePtr, rrHeader, rdata]);
}

function buildResponse(query: Buffer): Buffer {
  if (query.length < 12) return Buffer.alloc(0);

  const txId = query.readUInt16BE(0);
  const decoded = decodeDnsName(query, 12);
  const domain = decoded.name.toLowerCase();
  const qtype = query.readUInt16BE(decoded.nextOffset);
  const questionSection = query.subarray(12, decoded.nextOffset + 4);

  const answers: Buffer[] = [];
  let authenticatedData = true;

  if (domain === 'unsigned.test.local') {
    authenticatedData = false;
  } else if (domain === 'rsa4096.test.local') {
    // RSA-4096 public key per RFC 3110: 1-byte exp len (3) + 65537 + 512-byte modulus
    const rsa4096Key = Buffer.concat([Buffer.from([3, 0x01, 0x00, 0x01]), Buffer.alloc(512, 0x55)]);
    const kskRdata = makeDnskeyRdata(257, 10, rsa4096Key);
    const zskRdata = makeDnskeyRdata(256, 10, rsa4096Key);
    const kskTag = computeDnskeyTag(kskRdata);

    if (qtype === RR_TYPE_DNSKEY) {
      answers.push(buildAnswerRecord(RR_TYPE_DNSKEY, kskRdata));
      answers.push(buildAnswerRecord(RR_TYPE_DNSKEY, zskRdata));
      answers.push(buildAnswerRecord(RR_TYPE_RRSIG, makeRrsigRdata(RR_TYPE_DNSKEY, 10, kskTag, domain)));
    } else if (qtype === RR_TYPE_DS) {
      answers.push(buildAnswerRecord(RR_TYPE_DS, makeDsRdata(kskTag, 10, 4)));
      answers.push(buildAnswerRecord(RR_TYPE_RRSIG, makeRrsigRdata(RR_TYPE_DS, 10, kskTag, 'local')));
    }
  } else {
    // Default / cnsa1.test.local / expired.test.local: ECDSAP384SHA384 (Alg 14) + DS SHA-384 (Type 4)
    const isExpired = domain === 'expired.test.local';
    const kskRdata = makeDnskeyRdata(257, 14, Buffer.alloc(96, 0x11));
    const zskRdata = makeDnskeyRdata(256, 14, Buffer.alloc(96, 0x22));
    const kskTag = computeDnskeyTag(kskRdata);

    if (qtype === RR_TYPE_DNSKEY) {
      answers.push(buildAnswerRecord(RR_TYPE_DNSKEY, kskRdata));
      answers.push(buildAnswerRecord(RR_TYPE_DNSKEY, zskRdata));
      answers.push(
        buildAnswerRecord(RR_TYPE_RRSIG, makeRrsigRdata(RR_TYPE_DNSKEY, 14, kskTag, domain, isExpired))
      );
    } else if (qtype === RR_TYPE_DS) {
      answers.push(buildAnswerRecord(RR_TYPE_DS, makeDsRdata(kskTag, 14, 4)));
      answers.push(
        buildAnswerRecord(RR_TYPE_RRSIG, makeRrsigRdata(RR_TYPE_DS, 14, kskTag, 'local', isExpired))
      );
    }
  }

  const header = Buffer.alloc(12);
  header.writeUInt16BE(txId, 0);
  // QR=1 (0x8000), RD=1 (0x0100), RA=1 (0x0080), AD (0x0020)
  header.writeUInt16BE(0x8180 | (authenticatedData ? 0x0020 : 0), 2);
  header.writeUInt16BE(1, 4); // QDCOUNT
  header.writeUInt16BE(answers.length, 6); // ANCOUNT
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  return Buffer.concat([header, questionSection, ...answers]);
}

const server = dgram.createSocket('udp4');

server.on('message', (msg, rinfo) => {
  try {
    const resp = buildResponse(msg);
    if (resp.length > 0) {
      server.send(resp, rinfo.port, rinfo.address);
    }
  } catch (err) {
    console.error('[mock-dnssec] Error handling query:', err);
  }
});

server.on('listening', () => {
  console.log(`[mock-dnssec] Listening on udp://${HOST}:${PORT}`);
  console.log('  Test domains:');
  console.log('    • cnsa1.test.local    -> ECDSAP384SHA384 + DS SHA-384 (CNSA 1.0)');
  console.log('    • rsa4096.test.local  -> RSASHA512 4096-bit + DS SHA-384 (CNSA 1.0)');
  console.log('    • expired.test.local  -> ECDSAP384SHA384 + Expired RRSIG (NON-CNSA)');
  console.log('    • unsigned.test.local -> Unsigned zone (NON-CNSA)');
});

server.bind(PORT, HOST);
