import { exec, execFile } from 'child_process';
import tls from 'tls';
import { X509Certificate } from 'crypto';
import {
  assessCnsaCompliance,
  evaluateCertificateKey,
  evaluateCertificateSignature,
  evaluateKeyExchange,
  evaluateProtocol,
  type CnsaAssessment,
  type CnsaLevel
} from './cnsa';

import type { SshScanDetails } from './sshScanner';

export type ScanProtocol = 'tls' | 'ssh';
export type ProbeStatus = 'supported' | 'rejected' | 'unsupported_by_client';

export interface ProtocolProbeResult {
  version: string;
  status: ProbeStatus;
  cipher?: string;
  cnsaLevel: CnsaLevel;
}

export interface GroupProbeResult {
  group: string;
  category: 'pqc_cnsa' | 'pqc_other' | 'classical_cnsa' | 'classical_other';
  status: ProbeStatus;
  cnsaLevel: CnsaLevel;
}

export interface CertificateInfo {
  subject: string;
  issuer: string;
  publicKeyAlgorithm: string;
  signatureAlgorithm: string;
  validFrom: string;
  validTo: string;
  isPqc: boolean;
  cnsaKeyLevel?: CnsaLevel;
  cnsaSignatureLevel?: CnsaLevel;
}

export interface ScanResult {
  host: string;
  port: number;
  protocol?: ScanProtocol;
  success: boolean;
  error?: string;
  tlsVersion?: string;
  cipher?: string;
  keyExchangeGroup?: string;
  isPqcKeyExchange: boolean;
  isPqcCertificate: boolean;
  isQuantumReady: boolean;
  isHybrid: boolean;
  certificates: CertificateInfo[];
  protocolSupport?: ProtocolProbeResult[];
  groupSupport?: GroupProbeResult[];
  ssh?: SshScanDetails;
  cnsa?: CnsaAssessment;
  rawOutput?: string;
}

const PROTOCOL_PROBES: Array<{
  version: string;
  opensslFlag: string;
  extraArgs?: string[];
  nodeVersion: tls.SecureVersion;
}> = [
  { version: 'TLSv1.3', opensslFlag: '-tls1_3', nodeVersion: 'TLSv1.3' },
  { version: 'TLSv1.2', opensslFlag: '-tls1_2', nodeVersion: 'TLSv1.2' },
  { version: 'TLSv1.1', opensslFlag: '-tls1_1', extraArgs: ['-cipher', 'DEFAULT:@SECLEVEL=0'], nodeVersion: 'TLSv1.1' },
  { version: 'TLSv1.0', opensslFlag: '-tls1', extraArgs: ['-cipher', 'DEFAULT:@SECLEVEL=0'], nodeVersion: 'TLSv1' }
];

const GROUP_PROBES: Array<{
  group: string;
  category: GroupProbeResult['category'];
  nodeCurve?: string;
}> = [
  // CNSA 2.0 / PQC
  { group: 'SecP384r1MLKEM1024', category: 'pqc_cnsa' },
  { group: 'MLKEM1024', category: 'pqc_cnsa' },
  // Non-CNSA PQC / Hybrid
  { group: 'X25519MLKEM768', category: 'pqc_other' },
  { group: 'SecP256r1MLKEM768', category: 'pqc_other' },
  { group: 'MLKEM768', category: 'pqc_other' },
  // CNSA 1.0 Classical
  { group: 'secp384r1', category: 'classical_cnsa', nodeCurve: 'secp384r1' },
  { group: 'secp521r1', category: 'classical_cnsa', nodeCurve: 'secp521r1' },
  { group: 'ffdhe3072', category: 'classical_cnsa' },
  // Non-CNSA Classical
  { group: 'X25519', category: 'classical_other', nodeCurve: 'X25519' },
  { group: 'prime256v1', category: 'classical_other', nodeCurve: 'prime256v1' },
  { group: 'ffdhe2048', category: 'classical_other' }
];

// Lists of algorithms that indicate PQC (Post-Quantum Cryptography)
const PQC_GROUPS = [
  'mlkem', 'kyber', 
  'x25519mlkem768', 'x25519_mlkem768', 'x25519mlkem',
  'secp256r1mlkem768', 'secp256r1_mlkem768',
  'x25519kyber768', 'x25519_kyber768', 'x25519kyber768draft00'
];

const PQC_CERT_ALGS = [
  'mldsa', 'ml-dsa', 'dilithium', 'falcon', 'slhdsa', 'slh-dsa', 'sphincs'
];

function isPqcGroup(group?: string): boolean {
  if (!group) return false;
  const normalized = group.toLowerCase().replace(/[^a-z0-9]/g, '');
  return PQC_GROUPS.some(pqc => normalized.includes(pqc));
}

function isPqcCertAlg(alg?: string): boolean {
  if (!alg) return false;
  const normalized = alg.toLowerCase().replace(/[^a-z0-9]/g, '');
  return PQC_CERT_ALGS.some(pqc => normalized.includes(pqc));
}

/**
 * Execute an `openssl s_client` probe safely with stdin closed and a strict timeout.
 */
function runOpenSSLProbe(args: string[], timeoutMs = 4000): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = execFile('openssl', ['s_client', ...args], { timeout: timeoutMs }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        stdout: stdout || '',
        stderr: stderr || ''
      });
    });
    child.stdin?.end();
  });
}

/**
 * Enumerate supported TLS versions (1.0 - 1.3) using OpenSSL CLI.
 */
async function probeProtocolsWithOpenSSL(host: string, port: number): Promise<ProtocolProbeResult[]> {
  return Promise.all(
    PROTOCOL_PROBES.map(async (probe) => {
      const args = [
        '-connect',
        `${host}:${port}`,
        '-servername',
        host,
        probe.opensslFlag,
        ...(probe.extraArgs || [])
      ];
      const { stdout, stderr } = await runOpenSSLProbe(args);
      const combined = `${stdout}\n${stderr}`;

      const cipherMatch = stdout.match(/Cipher is\s+(\S+)/i);
      const cipher = cipherMatch ? cipherMatch[1].trim() : undefined;
      const negotiated = Boolean(cipher && cipher !== '(NONE)' && cipher !== '0000');

      let status: ProbeStatus = negotiated ? 'supported' : 'rejected';
      if (
        !negotiated &&
        /unknown option|unrecognized flag|no protocols available|unsupported protocol|disabled/i.test(stderr)
      ) {
        status = 'unsupported_by_client';
      }

      return {
        version: probe.version,
        status,
        cipher: negotiated ? cipher : undefined,
        cnsaLevel: evaluateProtocol(probe.version).level
      };
    })
  );
}

/**
 * Enumerate supported key exchange groups (PQC + CNSA 1.0 + non-CNSA) using OpenSSL CLI.
 */
async function probeGroupsWithOpenSSL(
  host: string,
  port: number,
  defaultNegotiatedGroup?: string
): Promise<GroupProbeResult[]> {
  const results = await Promise.all(
    GROUP_PROBES.map(async (probe) => {
      const args = [
        '-connect',
        `${host}:${port}`,
        '-servername',
        host,
        '-groups',
        probe.group
      ];
      const { stdout, stderr } = await runOpenSSLProbe(args);

      const cipherMatch = stdout.match(/Cipher is\s+(\S+)/i);
      const cipher = cipherMatch ? cipherMatch[1].trim() : undefined;
      const negotiated = Boolean(cipher && cipher !== '(NONE)' && cipher !== '0000');

      let status: ProbeStatus = negotiated ? 'supported' : 'rejected';
      if (
        !negotiated &&
        /error setting groups|unknown group|invalid group|cannot set groups/i.test(stderr)
      ) {
        status = 'unsupported_by_client';
      }

      return {
        group: probe.group,
        category: probe.category,
        status,
        cnsaLevel: evaluateKeyExchange(probe.group).level
      };
    })
  );

  // Ensure the default negotiated group is represented as supported
  if (defaultNegotiatedGroup) {
    const normalizedDefault = defaultNegotiatedGroup.toLowerCase().replace(/[^a-z0-9]/g, '');
    const existing = results.find(
      (r) => r.group.toLowerCase().replace(/[^a-z0-9]/g, '') === normalizedDefault
    );
    if (existing) {
      existing.status = 'supported';
    } else {
      const level = evaluateKeyExchange(defaultNegotiatedGroup).level;
      results.unshift({
        group: defaultNegotiatedGroup,
        category: isPqcGroup(defaultNegotiatedGroup)
          ? level === 'CNSA_2_0'
            ? 'pqc_cnsa'
            : 'pqc_other'
          : level === 'CNSA_1_0'
            ? 'classical_cnsa'
            : 'classical_other',
        status: 'supported',
        cnsaLevel: level
      });
    }
  }

  return results;
}

/**
 * Enumerate supported TLS versions using native Node.js TLS sockets.
 */
async function probeProtocolsWithNativeTLS(host: string, port: number): Promise<ProtocolProbeResult[]> {
  return Promise.all(
    PROTOCOL_PROBES.map(
      (probe) =>
        new Promise<ProtocolProbeResult>((resolve) => {
          try {
            const socket = tls.connect(
              {
                host,
                port,
                servername: host,
                rejectUnauthorized: false,
                minVersion: probe.nodeVersion,
                maxVersion: probe.nodeVersion
              },
              () => {
                const cipherInfo = socket.getCipher();
                socket.end();
                resolve({
                  version: probe.version,
                  status: 'supported',
                  cipher: cipherInfo?.name,
                  cnsaLevel: evaluateProtocol(probe.version).level
                });
              }
            );
            socket.setTimeout(3500);
            socket.on('timeout', () => {
              socket.destroy();
              resolve({
                version: probe.version,
                status: 'rejected',
                cnsaLevel: evaluateProtocol(probe.version).level
              });
            });
            socket.on('error', () => {
              resolve({
                version: probe.version,
                status: 'rejected',
                cnsaLevel: evaluateProtocol(probe.version).level
              });
            });
          } catch {
            resolve({
              version: probe.version,
              status: 'unsupported_by_client',
              cnsaLevel: evaluateProtocol(probe.version).level
            });
          }
        })
    )
  );
}

/**
 * Enumerate supported classical ECDH curves using native Node.js TLS sockets.
 */
async function probeGroupsWithNativeTLS(host: string, port: number): Promise<GroupProbeResult[]> {
  return Promise.all(
    GROUP_PROBES.map(
      (probe) =>
        new Promise<GroupProbeResult>((resolve) => {
          if (!probe.nodeCurve) {
            return resolve({
              group: probe.group,
              category: probe.category,
              status: 'unsupported_by_client',
              cnsaLevel: evaluateKeyExchange(probe.group).level
            });
          }
          try {
            const socket = tls.connect(
              {
                host,
                port,
                servername: host,
                rejectUnauthorized: false,
                ecdhCurve: probe.nodeCurve
              },
              () => {
                socket.end();
                resolve({
                  group: probe.group,
                  category: probe.category,
                  status: 'supported',
                  cnsaLevel: evaluateKeyExchange(probe.group).level
                });
              }
            );
            socket.setTimeout(3500);
            socket.on('timeout', () => {
              socket.destroy();
              resolve({
                group: probe.group,
                category: probe.category,
                status: 'rejected',
                cnsaLevel: evaluateKeyExchange(probe.group).level
              });
            });
            socket.on('error', () => {
              resolve({
                group: probe.group,
                category: probe.category,
                status: 'rejected',
                cnsaLevel: evaluateKeyExchange(probe.group).level
              });
            });
          } catch {
            resolve({
              group: probe.group,
              category: probe.category,
              status: 'unsupported_by_client',
              cnsaLevel: evaluateKeyExchange(probe.group).level
            });
          }
        })
    )
  );
}

/**
 * Perform a PQC scanning probe using the OpenSSL CLI tool.
 */
function scanWithOpenSSL(host: string, port: number): Promise<ScanResult> {
  return new Promise((resolve, reject) => {
    // Avoid command injection by validating host
    const sanitizedHost = host.trim().replace(/[^a-zA-Z0-9\.\-_]/g, '');
    const sanitizedPort = Number(port);
    
    if (!sanitizedHost || isNaN(sanitizedPort)) {
      return reject(new Error('Invalid host or port specified'));
    }

    const cmd = `openssl s_client -connect ${sanitizedHost}:${sanitizedPort} -servername ${sanitizedHost} -verify 5 </dev/null`;

    exec(cmd, (error, stdout, stderr) => {
      if (error) {
        return reject(error);
      }

      const result: ScanResult = {
        host: sanitizedHost,
        port: sanitizedPort,
        protocol: 'tls',
        success: true,
        isPqcKeyExchange: false,
        isPqcCertificate: false,
        isQuantumReady: false,
        isHybrid: false,
        certificates: []
      };

      // Parse output line by line
      const lines = stdout.split('\n');
      let currentCert: Partial<CertificateInfo> = {};
      let insideChain = false;

      for (const line of lines) {
        const trimmed = line.trim();

        // Detect certificate chain start
        if (trimmed.startsWith('Certificate chain')) {
          insideChain = true;
          continue;
        }

        // Parse certificate chain items
        if (insideChain) {
          if (trimmed.startsWith('---')) {
            // End of chain or segment
            if (currentCert.subject) {
              result.certificates.push(currentCert as CertificateInfo);
              currentCert = {};
            }
            insideChain = false;
            continue;
          }

          // Certificate chain details
          // Match index and subject: "0 s:CN = cloudflare.com" or similar
          const subjMatch = trimmed.match(/^\d+\s+s:(.+)$/);
          if (subjMatch) {
            if (currentCert.subject) {
              result.certificates.push(currentCert as CertificateInfo);
              currentCert = {};
            }
            currentCert.subject = subjMatch[1].trim();
            continue;
          }

          // Match issuer: "i:C = US, O = Google Trust Services, CN = WE1"
          const issuerMatch = trimmed.match(/^i:(.+)$/);
          if (issuerMatch && currentCert.subject) {
            currentCert.issuer = issuerMatch[1].trim();
            continue;
          }

          // Match public key and signature algorithm:
          // e.g. "a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256"
          // or   "a:PKEY: rsaEncryption, 2048 (bit); sigalg: RSA-SHA256"
          const algoMatch = trimmed.match(/^a:PKEY:\s*([^;]+);\s*sigalg:\s*(.+)$/);
          if (algoMatch && currentCert.subject) {
            currentCert.publicKeyAlgorithm = algoMatch[1].trim();
            currentCert.signatureAlgorithm = algoMatch[2].trim();
            currentCert.isPqc = isPqcCertAlg(currentCert.signatureAlgorithm) || isPqcCertAlg(currentCert.publicKeyAlgorithm);
            continue;
          }

          // Match validity: "v:NotBefore: May 10 21:14:06 2026 GMT; NotAfter: Aug  8 22:14:02 2026 GMT"
          const validityMatch = trimmed.match(/^v:NotBefore:\s*([^;]+);\s*NotAfter:\s*(.+)$/);
          if (validityMatch && currentCert.subject) {
            currentCert.validFrom = validityMatch[1].trim();
            currentCert.validTo = validityMatch[2].trim();
            continue;
          }
        }

        // Parse TLS negotiation info
        // Protocol: "Protocol: TLSv1.3"
        const protoMatch = trimmed.match(/^Protocol:\s*(.+)$/i);
        if (protoMatch) {
          result.tlsVersion = protoMatch[1].trim();
          continue;
        }

        // Cipher: "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
        const cipherMatch = trimmed.match(/Cipher is\s*(\S+)/i);
        if (cipherMatch) {
          result.cipher = cipherMatch[1].trim();
          continue;
        }

        // Key Exchange Group (TLS 1.3): "Negotiated TLS1.3 group: X25519MLKEM768"
        const groupMatch = trimmed.match(/^Negotiated TLS1.3 group:\s*(\S+)$/i);
        if (groupMatch) {
          result.keyExchangeGroup = groupMatch[1].trim();
          continue;
        }

        // Temp Key (TLS 1.2 or TLS 1.3 fallback): "Temp Key: ECDH, P-256, 256 bits"
        const tempKeyMatch = trimmed.match(/^Temp Key:\s*(.+)$/i);
        if (tempKeyMatch) {
          result.keyExchangeGroup = tempKeyMatch[1].trim();
          continue;
        }
      }

      // Cleanup remaining cert
      if (currentCert.subject) {
        result.certificates.push(currentCert as CertificateInfo);
      }

      // Map security categories
      result.isPqcKeyExchange = isPqcGroup(result.keyExchangeGroup);
      result.isPqcCertificate = result.certificates.some(c => c.isPqc);
      
      // Let's check hybrid status (Hybrid means key exchange has PQC hybrid group, e.g. X25519MLKEM768, while certificate might still be classic)
      result.isHybrid = result.isPqcKeyExchange && !result.isPqcCertificate;
      result.isQuantumReady = result.isPqcKeyExchange && result.isPqcCertificate;

      // Enumerate all supported TLS versions & key exchange groups in parallel
      Promise.all([
        probeProtocolsWithOpenSSL(sanitizedHost, sanitizedPort),
        probeGroupsWithOpenSSL(sanitizedHost, sanitizedPort, result.keyExchangeGroup)
      ]).then(([protocolSupport, groupSupport]) => {
        result.protocolSupport = protocolSupport;
        result.groupSupport = groupSupport;

        const supportedProtocols = protocolSupport
          .filter((p) => p.status === 'supported')
          .map((p) => p.version);
        const supportedGroups = groupSupport
          .filter((g) => g.status === 'supported')
          .map((g) => g.group);

        // If any supported group is PQC, reflect it in PQC status
        if (!result.isPqcKeyExchange && supportedGroups.some((g) => isPqcGroup(g))) {
          result.isPqcKeyExchange = true;
          result.isHybrid = !result.isPqcCertificate;
          result.isQuantumReady = result.isPqcCertificate;
        }

        // Attach per-certificate and overall CNSA 1.0 / 2.0 compliance assessment
        result.certificates.forEach((cert) => {
          cert.cnsaKeyLevel = evaluateCertificateKey(cert.publicKeyAlgorithm).level;
          cert.cnsaSignatureLevel = evaluateCertificateSignature(cert.signatureAlgorithm).level;
        });
        result.cnsa = assessCnsaCompliance({
          tlsVersion: result.tlsVersion,
          cipher: result.cipher,
          keyExchangeGroup: result.keyExchangeGroup,
          supportedProtocols,
          supportedGroups,
          certificates: result.certificates
        });

        resolve(result);
      });
    });
  });
}

/**
 * Fallback scanner using native Node.js TLS sockets (no OpenSSL command needed).
 */
function scanWithNativeTLS(host: string, port: number): Promise<ScanResult> {
  return new Promise((resolve) => {
    const result: ScanResult = {
      host,
      port,
      protocol: 'tls',
      success: false,
      isPqcKeyExchange: false,
      isPqcCertificate: false,
      isQuantumReady: false,
      isHybrid: false,
      certificates: []
    };

    const socket = tls.connect({
      host,
      port,
      servername: host,
      rejectUnauthorized: false
    }, () => {
      result.success = true;
      result.tlsVersion = socket.getProtocol() || undefined;
      
      const cipherInfo = socket.getCipher();
      if (cipherInfo) {
        result.cipher = cipherInfo.name;
      }

      // Check Ephemeral key info (often empty for hybrid TLS 1.3 in Node)
      const eph = socket.getEphemeralKeyInfo();
      if (eph && eph.name) {
        result.keyExchangeGroup = eph.name;
      }

      try {
        const formatPublicKey = (x509: X509Certificate): string => {
          const keyType = x509.publicKey.asymmetricKeyType || x509.publicKey.type;
          const details = x509.publicKey.asymmetricKeyDetails;
          if (details?.namedCurve) {
            return `${keyType.toUpperCase()} (${details.namedCurve})`;
          }
          if (details?.modulusLength) {
            return `${keyType.toUpperCase()}, ${details.modulusLength} (bit)`;
          }
          return keyType;
        };

        const peerCert = socket.getPeerCertificate(true);
        if (peerCert && peerCert.raw) {
          const x509 = new X509Certificate(peerCert.raw);
          const pubAlg = formatPublicKey(x509);
          const rootCert: CertificateInfo = {
            subject: x509.subject,
            issuer: x509.issuer,
            publicKeyAlgorithm: pubAlg,
            signatureAlgorithm: x509.signatureAlgorithm,
            validFrom: x509.validFrom,
            validTo: x509.validTo,
            isPqc: isPqcCertAlg(x509.signatureAlgorithm) || isPqcCertAlg(pubAlg),
            cnsaKeyLevel: evaluateCertificateKey(pubAlg).level,
            cnsaSignatureLevel: evaluateCertificateSignature(x509.signatureAlgorithm).level
          };
          result.certificates.push(rootCert);
          
          // Trace certificate chain if issuerCertificate is attached
          let currentIssuer = peerCert.issuerCertificate;
          while (currentIssuer && currentIssuer.raw && currentIssuer !== currentIssuer.issuerCertificate) {
            const x509Issuer = new X509Certificate(currentIssuer.raw);
            const issuerPubAlg = formatPublicKey(x509Issuer);
            result.certificates.push({
              subject: x509Issuer.subject,
              issuer: x509Issuer.issuer,
              publicKeyAlgorithm: issuerPubAlg,
              signatureAlgorithm: x509Issuer.signatureAlgorithm,
              validFrom: x509Issuer.validFrom,
              validTo: x509Issuer.validTo,
              isPqc: isPqcCertAlg(x509Issuer.signatureAlgorithm) || isPqcCertAlg(issuerPubAlg),
              cnsaKeyLevel: evaluateCertificateKey(issuerPubAlg).level,
              cnsaSignatureLevel: evaluateCertificateSignature(x509Issuer.signatureAlgorithm).level
            });
            currentIssuer = currentIssuer.issuerCertificate;
          }
        }
      } catch (err) {
        console.error('Error parsing X509 certificate natively:', err);
      }

      result.isPqcKeyExchange = isPqcGroup(result.keyExchangeGroup);
      result.isPqcCertificate = result.certificates.some(c => c.isPqc);
      result.isHybrid = result.isPqcKeyExchange && !result.isPqcCertificate;
      result.isQuantumReady = result.isPqcKeyExchange && result.isPqcCertificate;

      socket.end();

      Promise.all([
        probeProtocolsWithNativeTLS(host, port),
        probeGroupsWithNativeTLS(host, port)
      ]).then(([protocolSupport, groupSupport]) => {
        result.protocolSupport = protocolSupport;
        result.groupSupport = groupSupport;

        const supportedProtocols = protocolSupport
          .filter((p) => p.status === 'supported')
          .map((p) => p.version);
        const supportedGroups = groupSupport
          .filter((g) => g.status === 'supported')
          .map((g) => g.group);

        result.cnsa = assessCnsaCompliance({
          tlsVersion: result.tlsVersion,
          cipher: result.cipher,
          keyExchangeGroup: result.keyExchangeGroup,
          supportedProtocols,
          supportedGroups,
          certificates: result.certificates
        });

        resolve(result);
      });
    });

    socket.on('error', (err) => {
      result.error = err.message;
      resolve(result);
    });

    // Timeout connection after 5 seconds
    socket.setTimeout(5000);
    socket.on('timeout', () => {
      result.error = 'Connection timed out';
      socket.destroy();
      resolve(result);
    });
  });
}

/**
 * Main scanner function trying OpenSSL CLI first, falling back to native TLS.
 */
export async function scanTarget(host: string, port: number = 443): Promise<ScanResult> {
  try {
    const result = await scanWithOpenSSL(host, port);
    return result;
  } catch (err: any) {
    // If OpenSSL execution fails (e.g., command not found), fall back to native TLS
    console.warn(`OpenSSL scan failed or was unavailable, falling back to native TLS: ${err.message}`);
    const nativeResult = await scanWithNativeTLS(host, port);
    if (!nativeResult.success) {
      nativeResult.error = nativeResult.error || err.message;
    }
    return nativeResult;
  }
}
