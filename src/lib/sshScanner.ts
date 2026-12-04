import net from 'net';
import { assessSshCnsaCompliance } from './cnsa.ts';
import type { ScanResult } from './scanner.ts';
import { validateHost, validatePort } from './security.ts';

const MAX_SSH_BANNER_BYTES = 8 * 1024;
const MAX_SSH_PRE_BANNER_LINES = 32;
const MAX_SSH_TOTAL_BYTES = 128 * 1024;
const MAX_SSH_PRE_KEX_PACKETS = 16;

export interface SshScanDetails {
  banner: string;
  kexAlgorithms: string[];
  hostKeyAlgorithms: string[];
  ciphersClientToServer: string[];
  ciphersServerToClient: string[];
  macsClientToServer: string[];
  macsServerToClient: string[];
}

const SSH_MSG_KEXINIT = 20;

const SSH_PQC_KEX_PATTERNS = ['mlkem', 'sntrup', 'kyber'];
const SSH_PQC_HOSTKEY_PATTERNS = ['mldsa', 'ml-dsa', 'dilithium', 'falcon', 'lms', 'xmss', 'slh-dsa'];

function isSshPqcKex(alg: string): boolean {
  const n = alg.toLowerCase();
  return SSH_PQC_KEX_PATTERNS.some((p) => n.includes(p));
}

function isSshPqcHostKey(alg: string): boolean {
  const n = alg.toLowerCase();
  return SSH_PQC_HOSTKEY_PATTERNS.some((p) => n.includes(p));
}

/**
 * Parse an RFC 4253 SSH_MSG_KEXINIT payload buffer (starting at message type byte 20).
 */
export function parseSshKexInitPayload(payload: Buffer): Omit<SshScanDetails, 'banner'> {
  if (payload.length < 17 || payload[0] !== SSH_MSG_KEXINIT) {
    throw new Error('Invalid SSH_MSG_KEXINIT payload');
  }

  // Skip 1 byte msg type + 16 bytes random cookie
  let offset = 17;

  const readNameList = (): string[] => {
    if (offset + 4 > payload.length) {
      throw new Error('Truncated SSH_MSG_KEXINIT name-list length');
    }
    const len = payload.readUInt32BE(offset);
    offset += 4;
    if (offset + len > payload.length) {
      throw new Error('Truncated SSH_MSG_KEXINIT name-list data');
    }
    const raw = payload.subarray(offset, offset + len).toString('ascii');
    offset += len;
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  };

  const kexAlgorithms = readNameList();
  const hostKeyAlgorithms = readNameList();
  const ciphersClientToServer = readNameList();
  const ciphersServerToClient = readNameList();
  const macsClientToServer = readNameList();
  const macsServerToClient = readNameList();

  return {
    kexAlgorithms,
    hostKeyAlgorithms,
    ciphersClientToServer,
    ciphersServerToClient,
    macsClientToServer,
    macsServerToClient
  };
}

/**
 * Evaluate a parsed SSH banner + SSH_MSG_KEXINIT payload into a full ScanResult.
 */
export function buildSshScanResult(
  host: string,
  port: number,
  banner: string,
  payload: Buffer
): ScanResult {
  const parsed = parseSshKexInitPayload(payload);
  const allCiphers = Array.from(
    new Set([...parsed.ciphersClientToServer, ...parsed.ciphersServerToClient])
  );
  const allMacs = Array.from(
    new Set([...parsed.macsClientToServer, ...parsed.macsServerToClient])
  );

  const pqcKex = parsed.kexAlgorithms.filter(isSshPqcKex);
  const pqcHostKeys = parsed.hostKeyAlgorithms.filter(isSshPqcHostKey);

  const cnsa = assessSshCnsaCompliance({
    kexAlgorithms: parsed.kexAlgorithms,
    hostKeyAlgorithms: parsed.hostKeyAlgorithms,
    ciphers: allCiphers,
    macs: allMacs
  });

  const isPqcKeyExchange = pqcKex.length > 0;
  const isPqcCertificate = pqcHostKeys.length > 0;

  return {
    host,
    port,
    protocol: 'ssh',
    success: true,
    tlsVersion: banner,
    cipher: allCiphers[0],
    keyExchangeGroup: pqcKex[0] || parsed.kexAlgorithms[0],
    isPqcKeyExchange,
    isPqcCertificate,
    isHybrid: isPqcKeyExchange && !isPqcCertificate,
    isQuantumReady: isPqcKeyExchange && isPqcCertificate,
    certificates: [],
    ssh: {
      banner,
      ...parsed
    },
    cnsa
  };
}

/**
 * Perform a non-destructive SSH-2 banner + KEXINIT audit against host:port.
 */
export function scanSshTarget(host: string, port: number = 22, timeoutMs = 5000): Promise<ScanResult> {
  return new Promise((resolve) => {
    const sanitizedHost = validateHost(host);
    const sanitizedPort = validatePort(port, 22);

    const baseResult: ScanResult = {
      host: sanitizedHost || (typeof host === 'string' ? host.trim().slice(0, 253) : ''),
      port: sanitizedPort ?? 0,
      protocol: 'ssh',
      success: false,
      isPqcKeyExchange: false,
      isPqcCertificate: false,
      isQuantumReady: false,
      isHybrid: false,
      certificates: []
    };

    if (!sanitizedHost || sanitizedPort === null) {
      baseResult.error = 'Invalid SSH host or port specified';
      return resolve(baseResult);
    }

    let settled = false;
    const finish = (res: ScanResult) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(res);
    };

    let buffer = Buffer.alloc(0);
    let totalBytesReceived = 0;
    let preBannerLines = 0;
    let packetsSeen = 0;
    let banner: string | null = null;
    let bannerSent = false;

    const socket = net.createConnection({ host: sanitizedHost, port: sanitizedPort });
    socket.setTimeout(timeoutMs);

    socket.on('timeout', () => {
      baseResult.error = 'SSH connection timed out';
      finish(baseResult);
    });

    socket.on('error', (err) => {
      baseResult.error = err.message || 'SSH connection failed';
      finish(baseResult);
    });

    socket.on('connect', () => {
      // Send client identification string per RFC 4253 Section 4.2
      if (!bannerSent) {
        bannerSent = true;
        socket.write('SSH-2.0-PQCAuditor_1.0\r\n');
      }
    });

    socket.on('data', (chunk: Buffer) => {
      totalBytesReceived += chunk.length;
      if (totalBytesReceived > MAX_SSH_TOTAL_BYTES) {
        baseResult.error = 'SSH server response exceeded maximum allowed bytes';
        return finish(baseResult);
      }

      buffer = Buffer.concat([buffer, chunk]);

      // Step 1: Parse SSH identification banner (may be preceded by pre-banner lines)
      while (banner === null) {
        if (buffer.length > MAX_SSH_BANNER_BYTES) {
          baseResult.error = 'SSH banner exceeded maximum allowed size';
          return finish(baseResult);
        }

        const nlIdx = buffer.indexOf(0x0a); // '\n'
        if (nlIdx === -1) return; // Wait for full line

        const line = buffer
          .subarray(0, nlIdx)
          .toString('ascii')
          .replace(/\r$/, '')
          .trim();
        buffer = buffer.subarray(nlIdx + 1);

        if (line.startsWith('SSH-')) {
          banner = line;
          if (!banner.startsWith('SSH-2.0-') && !banner.startsWith('SSH-1.99-')) {
            baseResult.tlsVersion = banner;
            baseResult.error = `Legacy SSH protocol banner detected (${banner}); SSH-2.0 is required.`;
            return finish(baseResult);
          }
        } else if (++preBannerLines > MAX_SSH_PRE_BANNER_LINES) {
          baseResult.error = 'SSH server sent too many pre-banner lines';
          return finish(baseResult);
        }
      }

      // Step 2: Parse binary SSH packets until SSH_MSG_KEXINIT (type 20)
      while (buffer.length >= 5) {
        const packetLength = buffer.readUInt32BE(0);
        if (packetLength < 2 || packetLength > 65536) {
          baseResult.error = `Invalid SSH packet length (${packetLength})`;
          return finish(baseResult);
        }

        const totalLength = 4 + packetLength;
        if (buffer.length < totalLength) return; // Wait for full packet

        const paddingLength = buffer[4];
        const payloadLength = packetLength - paddingLength - 1;
        if (payloadLength <= 0 || 5 + payloadLength > totalLength) {
          baseResult.error = 'Malformed SSH packet padding';
          return finish(baseResult);
        }

        const payload = buffer.subarray(5, 5 + payloadLength);
        buffer = buffer.subarray(totalLength);

        if (payload[0] === SSH_MSG_KEXINIT) {
          try {
            return finish(buildSshScanResult(sanitizedHost, sanitizedPort, banner, payload));
          } catch (err: any) {
            baseResult.error = err.message || 'Failed to parse SSH_MSG_KEXINIT';
            return finish(baseResult);
          }
        }

        if (++packetsSeen > MAX_SSH_PRE_KEX_PACKETS) {
          baseResult.error = 'SSH server did not send KEXINIT within packet limit';
          return finish(baseResult);
        }
      }
    });

    socket.on('close', () => {
      if (!settled) {
        baseResult.error = baseResult.error || 'SSH server closed connection before sending KEXINIT';
        finish(baseResult);
      }
    });
  });
}
