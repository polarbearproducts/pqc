import dgram from 'dgram';
import net from 'net';
import dns from 'dns';
import {
  assessDnssecCnsaCompliance,
  DNSSEC_ALGORITHM_NAMES,
  DNSSEC_DIGEST_NAMES
} from './cnsa.ts';
import type { ScanResult } from './scanner.ts';

export interface DnskeyRecord {
  flags: number;
  role: 'KSK' | 'ZSK' | 'OTHER';
  protocol: number;
  algorithmId: number;
  algorithmName: string;
  keyTag: number;
  keyBits: number | null;
}

export interface DsRecord {
  keyTag: number;
  algorithmId: number;
  algorithmName: string;
  digestType: number;
  digestName: string;
  digestHex: string;
}

export interface RrsigRecord {
  typeCoveredId: number;
  typeCovered: string;
  algorithmId: number;
  algorithmName: string;
  signerName: string;
  inception: string;
  expiration: string;
  keyTag: number;
  expired: boolean;
}

export interface DnssecScanDetails {
  domain: string;
  resolverUsed: string;
  transport: 'udp' | 'tcp' | 'doh';
  signed: boolean;
  authenticatedData: boolean;
  dnskeys: DnskeyRecord[];
  dsRecords: DsRecord[];
  rrsigs: RrsigRecord[];
}

const RR_TYPE_DS = 43;
const RR_TYPE_RRSIG = 46;
const RR_TYPE_DNSKEY = 48;
const RR_TYPE_OPT = 41;

const RR_TYPE_NAMES: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  43: 'DS',
  46: 'RRSIG',
  47: 'NSEC',
  48: 'DNSKEY',
  50: 'NSEC3'
};

/**
 * Compute DNSKEY key tag per RFC 4034 Appendix B.
 */
export function computeDnskeyTag(rdata: Buffer): number {
  let ac = 0;
  for (let i = 0; i < rdata.length; i++) {
    ac += (i & 1) === 1 ? rdata[i] : rdata[i] << 8;
  }
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

/**
 * Extract RSA modulus bit length from RFC 3110 DNSKEY public key bytes.
 */
export function extractRsaKeyBits(publicKeyBytes: Buffer): number | null {
  if (publicKeyBytes.length < 3) return null;
  let offset = 0;
  let expLen = publicKeyBytes[0];
  if (expLen === 0) {
    if (publicKeyBytes.length < 4) return null;
    expLen = publicKeyBytes.readUInt16BE(1);
    offset = 3;
  } else {
    offset = 1;
  }
  const modOffset = offset + expLen;
  if (modOffset >= publicKeyBytes.length) return null;
  let modLen = publicKeyBytes.length - modOffset;
  // Strip any leading zero byte if present
  if (publicKeyBytes[modOffset] === 0 && modLen > 1) {
    modLen -= 1;
  }
  return modLen * 8;
}

/**
 * Encode a domain name into RFC 1035 label format.
 */
export function encodeDnsName(domain: string): Buffer {
  const cleaned = domain.replace(/\.$/, '');
  if (!cleaned) return Buffer.from([0]);
  const labels = cleaned.split('.').filter(Boolean);
  const parts: Buffer[] = [];
  for (const label of labels) {
    const buf = Buffer.from(label, 'ascii');
    parts.push(Buffer.from([buf.length]), buf);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

/**
 * Decode a DNS name from a wire-format message (supporting RFC 1035 compression pointers).
 */
export function decodeDnsName(msg: Buffer, offset: number): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let pos = offset;
  let jumped = false;
  let nextOffset = offset;
  let safety = 0;

  while (pos < msg.length && safety++ < 128) {
    const len = msg[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= msg.length) break;
      const pointer = ((len & 0x3f) << 8) | msg[pos + 1];
      if (!jumped) nextOffset = pos + 2;
      pos = pointer;
      jumped = true;
      continue;
    }
    pos += 1;
    if (pos + len > msg.length) break;
    labels.push(msg.subarray(pos, pos + len).toString('ascii'));
    pos += len;
  }

  return { name: labels.join('.') || '.', nextOffset };
}

/**
 * Build an RFC 1035 + EDNS0 (DO=1) DNS query packet.
 */
export function buildDnsQuery(domain: string, qtype: number, id = Math.floor(Math.random() * 65535)): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id & 0xffff, 0);
  // Flags: RD=1 (0x0100) + AD=1 (0x0020) => 0x0120
  header.writeUInt16BE(0x0120, 2);
  header.writeUInt16BE(1, 4); // QDCOUNT = 1
  header.writeUInt16BE(0, 6); // ANCOUNT = 0
  header.writeUInt16BE(0, 8); // NSCOUNT = 0
  header.writeUInt16BE(1, 10); // ARCOUNT = 1 (EDNS0 OPT)

  const qname = encodeDnsName(domain);
  const questionTail = Buffer.alloc(4);
  questionTail.writeUInt16BE(qtype, 0);
  questionTail.writeUInt16BE(1, 2); // CLASS IN

  // EDNS0 OPT pseudo-record with DO bit (0x8000) and 4096-byte UDP payload
  const opt = Buffer.alloc(11);
  opt[0] = 0; // root name
  opt.writeUInt16BE(RR_TYPE_OPT, 1);
  opt.writeUInt16BE(4096, 3); // UDP payload size
  opt[5] = 0; // extended RCODE
  opt[6] = 0; // EDNS version 0
  opt.writeUInt16BE(0x8000, 7); // DO=1 (DNSSEC OK)
  opt.writeUInt16BE(0, 9); // RDLENGTH = 0

  return Buffer.concat([header, qname, questionTail, opt]);
}

export interface ParsedDnsResponse {
  rcode: number;
  truncated: boolean;
  authenticatedData: boolean;
  dnskeys: DnskeyRecord[];
  dsRecords: DsRecord[];
  rrsigs: RrsigRecord[];
}

/**
 * Parse an RFC 1035 wire-format DNS response extracting DNSKEY, DS, and RRSIG records.
 */
export function parseDnsResponse(msg: Buffer, nowMs = Date.now()): ParsedDnsResponse {
  if (msg.length < 12) {
    throw new Error('DNS response packet too short');
  }

  const flags = msg.readUInt16BE(2);
  const rcode = flags & 0x000f;
  const truncated = Boolean(flags & 0x0200);
  const authenticatedData = Boolean(flags & 0x0020);

  const qdCount = msg.readUInt16BE(4);
  const anCount = msg.readUInt16BE(6);

  let offset = 12;

  // Skip questions
  for (let i = 0; i < qdCount; i++) {
    const decoded = decodeDnsName(msg, offset);
    offset = decoded.nextOffset + 4; // QTYPE + QCLASS
  }

  const dnskeys: DnskeyRecord[] = [];
  const dsRecords: DsRecord[] = [];
  const rrsigs: RrsigRecord[] = [];

  for (let i = 0; i < anCount && offset < msg.length; i++) {
    const decoded = decodeDnsName(msg, offset);
    offset = decoded.nextOffset;
    if (offset + 10 > msg.length) break;

    const rrType = msg.readUInt16BE(offset);
    const rdLength = msg.readUInt16BE(offset + 8);
    offset += 10;

    if (offset + rdLength > msg.length) break;
    const rdata = msg.subarray(offset, offset + rdLength);
    offset += rdLength;

    if (rrType === RR_TYPE_DNSKEY && rdata.length >= 4) {
      const keyFlags = rdata.readUInt16BE(0);
      const protocol = rdata[2];
      const algorithmId = rdata[3];
      const pubKey = rdata.subarray(4);
      const isRsa = [1, 5, 7, 8, 10].includes(algorithmId);
      const keyBits = isRsa
        ? extractRsaKeyBits(pubKey)
        : algorithmId === 13
          ? 256
          : algorithmId === 14
            ? 384
            : algorithmId === 15
              ? 256
              : algorithmId === 16
                ? 456
                : null;

      const role: DnskeyRecord['role'] =
        keyFlags === 257 ? 'KSK' : keyFlags === 256 ? 'ZSK' : 'OTHER';

      dnskeys.push({
        flags: keyFlags,
        role,
        protocol,
        algorithmId,
        algorithmName: DNSSEC_ALGORITHM_NAMES[algorithmId] || `ALG-${algorithmId}`,
        keyTag: computeDnskeyTag(rdata),
        keyBits
      });
    } else if (rrType === RR_TYPE_DS && rdata.length >= 4) {
      const keyTag = rdata.readUInt16BE(0);
      const algorithmId = rdata[2];
      const digestType = rdata[3];
      const digestHex = rdata.subarray(4).toString('hex').toUpperCase();

      dsRecords.push({
        keyTag,
        algorithmId,
        algorithmName: DNSSEC_ALGORITHM_NAMES[algorithmId] || `ALG-${algorithmId}`,
        digestType,
        digestName: DNSSEC_DIGEST_NAMES[digestType] || `DIGEST-${digestType}`,
        digestHex
      });
    } else if (rrType === RR_TYPE_RRSIG && rdata.length >= 18) {
      const typeCoveredId = rdata.readUInt16BE(0);
      const algorithmId = rdata[2];
      const expirationSec = rdata.readUInt32BE(8);
      const inceptionSec = rdata.readUInt32BE(12);
      const keyTag = rdata.readUInt16BE(16);
      const signer = decodeDnsName(msg, offset - rdLength + 18);

      rrsigs.push({
        typeCoveredId,
        typeCovered: RR_TYPE_NAMES[typeCoveredId] || `TYPE${typeCoveredId}`,
        algorithmId,
        algorithmName: DNSSEC_ALGORITHM_NAMES[algorithmId] || `ALG-${algorithmId}`,
        signerName: signer.name,
        inception: new Date(inceptionSec * 1000).toISOString(),
        expiration: new Date(expirationSec * 1000).toISOString(),
        keyTag,
        expired: expirationSec * 1000 < nowMs
      });
    }
  }

  return { rcode, truncated, authenticatedData, dnskeys, dsRecords, rrsigs };
}

function queryUdp(packet: Buffer, resolver: string, port: number, timeoutMs = 3500): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const isIpv6 = resolver.includes(':');
    const socket = dgram.createSocket(isIpv6 ? 'udp6' : 'udp4');
    const timer = setTimeout(() => {
      socket.close();
      reject(new Error('UDP DNS query timed out'));
    }, timeoutMs);

    socket.once('message', (msg) => {
      clearTimeout(timer);
      socket.close();
      resolve(msg);
    });

    socket.once('error', (err) => {
      clearTimeout(timer);
      socket.close();
      reject(err);
    });

    socket.send(packet, port, resolver, (err) => {
      if (err) {
        clearTimeout(timer);
        socket.close();
        reject(err);
      }
    });
  });
}

function queryTcp(packet: Buffer, resolver: string, port: number, timeoutMs = 4000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: resolver, port });
    socket.setTimeout(timeoutMs);

    let buffer = Buffer.alloc(0);

    socket.on('connect', () => {
      const lenPrefix = Buffer.alloc(2);
      lenPrefix.writeUInt16BE(packet.length, 0);
      socket.write(Buffer.concat([lenPrefix, packet]));
    });

    socket.on('data', (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length >= 2) {
        const expectedLen = buffer.readUInt16BE(0);
        if (buffer.length >= 2 + expectedLen) {
          const msg = buffer.subarray(2, 2 + expectedLen);
          socket.destroy();
          resolve(msg);
        }
      }
    });

    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error('TCP DNS query timed out'));
    });

    socket.on('error', (err) => {
      socket.destroy();
      reject(err);
    });
  });
}

async function queryDoh(packet: Buffer, timeoutMs = 4500): Promise<Buffer> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch('https://cloudflare-dns.com/dns-query', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/dns-message',
        Accept: 'application/dns-message'
      },
      body: new Uint8Array(packet),
      signal: controller.signal
    });
    if (!res.ok) {
      throw new Error(`DoH resolver returned HTTP ${res.status}`);
    }
    const arrayBuf = await res.arrayBuffer();
    return Buffer.from(arrayBuf);
  } finally {
    clearTimeout(timer);
  }
}

async function executeDnsQuery(
  domain: string,
  qtype: number,
  resolver: string,
  port: number,
  allowDohFallback: boolean
): Promise<{ parsed: ParsedDnsResponse; transport: 'udp' | 'tcp' | 'doh'; resolverUsed: string }> {
  const packet = buildDnsQuery(domain, qtype);

  try {
    const udpResp = await queryUdp(packet, resolver, port);
    const parsed = parseDnsResponse(udpResp);
    if (!parsed.truncated) {
      return { parsed, transport: 'udp', resolverUsed: `${resolver}:${port}` };
    }
    // Retry over TCP when truncated (common for large DNSKEY responses)
    const tcpResp = await queryTcp(packet, resolver, port);
    return { parsed: parseDnsResponse(tcpResp), transport: 'tcp', resolverUsed: `${resolver}:${port}` };
  } catch {
    // Try TCP directly in case UDP/53 is blocked
    try {
      const tcpResp = await queryTcp(packet, resolver, port);
      return { parsed: parseDnsResponse(tcpResp), transport: 'tcp', resolverUsed: `${resolver}:${port}` };
    } catch (tcpErr) {
      if (!allowDohFallback) {
        throw tcpErr;
      }
      // Fallback to DNS-over-HTTPS (RFC 8484)
      const dohResp = await queryDoh(packet);
      return { parsed: parseDnsResponse(dohResp), transport: 'doh', resolverUsed: 'https://cloudflare-dns.com/dns-query (DoH)' };
    }
  }
}

/**
 * Determine the host/system default DNS resolver IP.
 */
export function getSystemDefaultResolver(): string {
  try {
    const servers = dns.getServers();
    if (servers && servers.length > 0) {
      return servers[0];
    }
  } catch {
    // Ignore and fall back
  }
  return '1.1.1.1';
}

/**
 * Assemble a unified ScanResult from parsed DNSSEC DNSKEY + DS responses.
 */
export function buildDnssecScanResult(
  domain: string,
  port: number,
  resolverUsed: string,
  transport: 'udp' | 'tcp' | 'doh',
  dnskeyResp: ParsedDnsResponse,
  dsResp: ParsedDnsResponse
): ScanResult {
  const dnskeys = dnskeyResp.dnskeys;
  const dsRecords = dsResp.dsRecords;
  const rrsigs = [...dnskeyResp.rrsigs, ...dsResp.rrsigs];
  const signed = dnskeys.length > 0;
  const authenticatedData = dnskeyResp.authenticatedData || dsResp.authenticatedData;

  const cnsa = assessDnssecCnsaCompliance({
    signed,
    dnskeys,
    dsRecords,
    rrsigs
  });

  const primaryKey = dnskeys.find((k) => k.role === 'KSK') || dnskeys[0];
  const primaryAlgLabel = primaryKey
    ? `${primaryKey.algorithmName}${primaryKey.keyBits ? ` (${primaryKey.keyBits}-bit)` : ''}`
    : 'Unsigned';

  return {
    host: domain,
    port,
    protocol: 'dnssec',
    success: true,
    tlsVersion: signed ? `DNSSEC (${transport.toUpperCase()})` : `Unsigned DNS (${transport.toUpperCase()})`,
    cipher: dsRecords[0] ? `DS ${dsRecords[0].digestName}` : 'No DS Record',
    keyExchangeGroup: primaryAlgLabel,
    isPqcKeyExchange: false,
    isPqcCertificate: false,
    isHybrid: false,
    isQuantumReady: false,
    certificates: [],
    dnssec: {
      domain,
      resolverUsed,
      transport,
      signed,
      authenticatedData,
      dnskeys,
      dsRecords,
      rrsigs
    },
    cnsa
  };
}

/**
 * Perform a non-destructive DNSSEC audit for a domain.
 */
export async function scanDnssecTarget(
  domain: string,
  port: number = 53,
  customResolver?: string
): Promise<ScanResult> {
  const sanitizedDomain = domain.trim().replace(/[^a-zA-Z0-9.\-_]/g, '').replace(/\.$/, '');
  const sanitizedPort = Number(port) || 53;

  const baseError: ScanResult = {
    host: sanitizedDomain,
    port: sanitizedPort,
    protocol: 'dnssec',
    success: false,
    isPqcKeyExchange: false,
    isPqcCertificate: false,
    isQuantumReady: false,
    isHybrid: false,
    certificates: []
  };

  if (!sanitizedDomain) {
    baseError.error = 'Invalid domain name specified';
    return baseError;
  }

  const sanitizedResolver = customResolver
    ? customResolver.trim().replace(/[^a-zA-Z0-9.:]/g, '')
    : '';
  const resolver = sanitizedResolver || getSystemDefaultResolver();
  const allowDohFallback = !sanitizedResolver;

  try {
    const [dnskeyResult, dsResult] = await Promise.all([
      executeDnsQuery(sanitizedDomain, RR_TYPE_DNSKEY, resolver, sanitizedPort, allowDohFallback),
      executeDnsQuery(sanitizedDomain, RR_TYPE_DS, resolver, sanitizedPort, allowDohFallback)
    ]);

    return buildDnssecScanResult(
      sanitizedDomain,
      sanitizedPort,
      dnskeyResult.resolverUsed,
      dnskeyResult.transport,
      dnskeyResult.parsed,
      dsResult.parsed
    );
  } catch (err: any) {
    baseError.error = err.message || 'DNSSEC query failed';
    return baseError;
  }
}
