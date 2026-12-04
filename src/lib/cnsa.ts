export type CnsaLevel = 'CNSA_2_0' | 'CNSA_1_0' | 'NON_COMPLIANT' | 'UNKNOWN';

export interface CnsaFinding {
  category:
    | 'protocol'
    | 'key_exchange'
    | 'cipher'
    | 'mac'
    | 'host_key'
    | 'dnskey'
    | 'ds_digest'
    | 'rrsig'
    | 'certificate_key'
    | 'certificate_signature';
  algorithm: string;
  level: CnsaLevel;
  reason: string;
  target?: string; // e.g., certificate CN or index
}

export interface CnsaAssessment {
  overallLevel: CnsaLevel;
  summary: string;
  findings: CnsaFinding[];
  disallowedAlgorithms: string[];
}

function normalize(value?: string): string {
  return (value || '').trim().toLowerCase();
}

/**
 * Extract bit length from strings like "rsaEncryption, 2048 (bit)", "DH, 3072 bits", "ffdhe3072", "RSA 4096"
 */
function extractBits(value: string): number | null {
  const match = value.match(/(?:^|[^0-9])(512|768|1024|1536|2048|3072|4096|6144|8192)(?:[^0-9]|$)/);
  return match ? parseInt(match[1], 10) : null;
}

/**
 * Evaluate TLS protocol version against CNSA guidance.
 */
export function evaluateProtocol(tlsVersion?: string): CnsaFinding {
  const raw = tlsVersion || 'Unknown';
  const v = normalize(tlsVersion);

  if (!v) {
    return {
      category: 'protocol',
      algorithm: raw,
      level: 'UNKNOWN',
      reason: 'TLS protocol version could not be determined.'
    };
  }

  if (v.includes('1.3')) {
    return {
      category: 'protocol',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'TLS 1.3 is approved for CNSA 1.0 and required for CNSA 2.0 PQC key establishment.'
    };
  }

  if (v.includes('1.2')) {
    return {
      category: 'protocol',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'TLS 1.2 is permitted under CNSA 1.0 with approved suites, but TLS 1.3 is required for CNSA 2.0.'
    };
  }

  return {
    category: 'protocol',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `Deprecated protocol (${raw}) is prohibited under both CNSA 1.0 and CNSA 2.0.`
  };
}

/**
 * Evaluate key establishment / key exchange group against CNSA 1.0 and CNSA 2.0.
 */
export function evaluateKeyExchange(group?: string): CnsaFinding {
  const raw = group || 'Unknown';
  const g = normalize(group);
  const compact = g.replace(/[^a-z0-9]/g, '');

  if (!g || g === 'unknown') {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'UNKNOWN',
      reason: 'Negotiated key exchange group was not exposed by the TLS handshake.'
    };
  }

  // Pairing-based cryptography (explicitly disallowed)
  if (compact.includes('bls12') || compact.includes('bn254') || compact.includes('pairing')) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: 'Pairing-based cryptography is not approved in CNSA 1.0 or CNSA 2.0.'
    };
  }

  // CNSA 2.0: ML-KEM-1024 (pure or hybrid with CNSA 1.0 curve P-384 / P-521)
  if (compact.includes('mlkem1024')) {
    if (compact.includes('x25519') || compact.includes('p256') || compact.includes('secp256')) {
      return {
        category: 'key_exchange',
        algorithm: raw,
        level: 'NON_COMPLIANT',
        reason: 'Uses ML-KEM-1024, but paired with a non-CNSA classical curve (only P-384 or P-521 are CNSA-approved).'
      };
    }
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'ML-KEM-1024 satisfies CNSA 2.0 quantum-resistant key establishment requirements.'
    };
  }

  // Non-CNSA PQC groups (ML-KEM-512, ML-KEM-768, Kyber drafts, X25519MLKEM768)
  if (compact.includes('mlkem') || compact.includes('kyber')) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: 'Post-quantum/hybrid group is below CNSA 2.0 strength (CNSA 2.0 mandates ML-KEM-1024) or uses a non-CNSA curve (e.g. X25519/P-256).'
    };
  }

  // CNSA 1.0 approved elliptic curves: P-384 (secp384r1) and P-521 (secp521r1)
  if (
    compact.includes('secp384r1') ||
    compact.includes('p384') ||
    compact.includes('prime384v1') ||
    compact.includes('secp521r1') ||
    compact.includes('p521')
  ) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'Approved for CNSA 1.0 classical key exchange (P-384/P-521); migrate to ML-KEM-1024 for CNSA 2.0.'
    };
  }

  // Non-CNSA elliptic curves: X25519, X448, P-256, P-224, P-192, Brainpool, secp256k1
  if (
    compact.includes('x25519') ||
    compact.includes('x448') ||
    compact.includes('p256') ||
    compact.includes('secp256') ||
    compact.includes('prime256') ||
    compact.includes('p224') ||
    compact.includes('secp224') ||
    compact.includes('p192') ||
    compact.includes('secp192') ||
    compact.includes('brainpool')
  ) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Elliptic curve (${raw}) is not approved in CNSA 1.0 or CNSA 2.0 (CNSA 1.0 permits only P-384 or P-521).`
    };
  }

  // Finite-field Diffie-Hellman (DH / FFDHE / DHE)
  if (compact.includes('dh') || compact.includes('ffdhe')) {
    const bits = extractBits(g);
    if (bits !== null && bits >= 3072) {
      return {
        category: 'key_exchange',
        algorithm: raw,
        level: 'CNSA_1_0',
        reason: `DH-${bits} meets CNSA 1.0 (>= 3072-bit); migrate to ML-KEM-1024 for CNSA 2.0.`
      };
    }
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Deprecated or insufficient Diffie-Hellman group (${raw}); CNSA 1.0 requires >= 3072-bit DH.`
    };
  }

  return {
    category: 'key_exchange',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `Key exchange algorithm (${raw}) is not on the CNSA 1.0 or CNSA 2.0 approved list.`
  };
}

/**
 * Evaluate negotiated TLS cipher suite against CNSA 1.0 / 2.0 (AES-256 + SHA-384/512).
 */
export function evaluateCipherSuite(cipher?: string): CnsaFinding {
  const raw = cipher || 'Unknown';
  const c = normalize(cipher);

  if (!c) {
    return {
      category: 'cipher',
      algorithm: raw,
      level: 'UNKNOWN',
      reason: 'Cipher suite could not be determined.'
    };
  }

  const hasAes256 = c.includes('aes_256') || c.includes('aes256');
  const hasSha384Or512 = c.includes('sha384') || c.includes('sha512');
  const hasGcm = c.includes('gcm');

  if (hasAes256 && hasGcm && hasSha384Or512) {
    return {
      category: 'cipher',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'AES-256-GCM with SHA-384/512 is approved for both CNSA 1.0 and CNSA 2.0.'
    };
  }

  const reasons: string[] = [];
  if (!hasAes256) reasons.push('requires AES-256 (AES-128, ChaCha20, 3DES, RC4 are not CNSA-approved)');
  if (!hasSha384Or512) reasons.push('requires SHA-384 or SHA-512 (SHA-256/SHA-1 are not CNSA-approved)');
  if (hasAes256 && !hasGcm) reasons.push('AES-256-GCM is required for TLS AEAD');

  return {
    category: 'cipher',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `Cipher suite (${raw}) is not CNSA-compliant: ${reasons.join('; ')}.`
  };
}

function isLmsAlgorithm(rawNormalized: string, compact: string): boolean {
  return (
    /\blms\b/.test(rawNormalized) ||
    compact === 'lms' ||
    compact.includes('hsslms') ||
    compact.includes('lmots')
  );
}

/**
 * Evaluate a certificate's public key algorithm against CNSA 1.0 / 2.0.
 */
export function evaluateCertificateKey(publicKeyAlgorithm: string, target?: string): CnsaFinding {
  const raw = publicKeyAlgorithm || 'Unknown';
  const k = normalize(publicKeyAlgorithm);
  const compact = k.replace(/[^a-z0-9]/g, '');

  // CNSA 2.0 approved signature/certificate keys: ML-DSA-87, LMS, XMSS
  if (compact.includes('mldsa87') || isLmsAlgorithm(k, compact) || compact.includes('xmss')) {
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'Certificate public key uses a CNSA 2.0 quantum-resistant signature algorithm.',
      target
    };
  }

  // Other PQC signature algorithms (not CNSA 2.0)
  if (
    compact.includes('mldsa') ||
    compact.includes('dilithium') ||
    compact.includes('falcon') ||
    compact.includes('slhdsa') ||
    compact.includes('sphincs')
  ) {
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `PQC algorithm (${raw}) is not CNSA 2.0 approved (CNSA 2.0 specifies ML-DSA-87, LMS, or XMSS).`,
      target
    };
  }

  // Explicitly disallowed: EdDSA (Ed25519 / Ed448)
  if (compact.includes('ed25519') || compact.includes('ed448') || compact.includes('eddsa')) {
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `EdDSA (${raw}) is not approved in CNSA 1.0 or CNSA 2.0.`,
      target
    };
  }

  // Explicitly disallowed: DSA (note: check after eddsa/mldsa/ecdsa)
  if (
    /\bdsa\b/.test(k) ||
    compact.includes('dsaencryption') ||
    (compact.includes('dsa') && !compact.includes('ecdsa') && !compact.includes('mldsa') && !compact.includes('slhdsa') && !compact.includes('eddsa'))
  ) {
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: 'DSA is explicitly disallowed in CNSA 1.0 and CNSA 2.0.',
      target
    };
  }

  // Pairing-based cryptography
  if (compact.includes('bls12') || compact.includes('bn254') || compact.includes('pairing')) {
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: 'Pairing-based cryptography is not approved in CNSA 1.0 or CNSA 2.0.',
      target
    };
  }

  // Elliptic Curve (EC / ECDSA)
  if (compact.includes('ec') || compact.includes('prime') || compact.includes('secp') || compact.includes('brainpool')) {
    if (
      compact.includes('secp384r1') ||
      compact.includes('p384') ||
      compact.includes('prime384v1') ||
      compact.includes('secp521r1') ||
      compact.includes('p521')
    ) {
      return {
        category: 'certificate_key',
        algorithm: raw,
        level: 'CNSA_1_0',
        reason: 'ECDSA with P-384/P-521 is approved for CNSA 1.0; migrate to ML-DSA-87 for CNSA 2.0.',
        target
      };
    }
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Elliptic curve (${raw}) is not CNSA-approved (CNSA 1.0 permits only P-384 or P-521).`,
      target
    };
  }

  // RSA
  if (compact.includes('rsa')) {
    const bits = extractBits(k);
    if (bits !== null && bits >= 3072) {
      return {
        category: 'certificate_key',
        algorithm: raw,
        level: 'CNSA_1_0',
        reason: `RSA-${bits} meets CNSA 1.0 (>= 3072-bit); migrate to ML-DSA-87 for CNSA 2.0.`,
        target
      };
    }
    if (bits !== null) {
      return {
        category: 'certificate_key',
        algorithm: raw,
        level: 'NON_COMPLIANT',
        reason: `RSA-${bits} is below the CNSA 1.0 minimum of 3072 bits.`,
        target
      };
    }
    return {
      category: 'certificate_key',
      algorithm: raw,
      level: 'UNKNOWN',
      reason: 'RSA key size could not be determined to verify the 3072-bit CNSA 1.0 minimum.',
      target
    };
  }

  return {
    category: 'certificate_key',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `Public key algorithm (${raw}) is not approved in CNSA 1.0 or CNSA 2.0.`,
    target
  };
}

/**
 * Evaluate a certificate's signature algorithm against CNSA 1.0 / 2.0.
 */
export function evaluateCertificateSignature(signatureAlgorithm: string, target?: string): CnsaFinding {
  const raw = signatureAlgorithm || 'Unknown';
  const s = normalize(signatureAlgorithm);
  const compact = s.replace(/[^a-z0-9]/g, '');

  // CNSA 2.0 PQC signatures
  if (compact.includes('mldsa87') || isLmsAlgorithm(s, compact) || compact.includes('xmss')) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'Signature algorithm meets CNSA 2.0 requirements.',
      target
    };
  }

  // Non-CNSA PQC signatures
  if (
    compact.includes('mldsa') ||
    compact.includes('dilithium') ||
    compact.includes('falcon') ||
    compact.includes('slhdsa') ||
    compact.includes('sphincs')
  ) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `PQC signature (${raw}) is not CNSA 2.0 approved (requires ML-DSA-87, LMS, or XMSS).`,
      target
    };
  }

  // Disallowed EdDSA / DSA / Pairing
  if (compact.includes('ed25519') || compact.includes('ed448') || compact.includes('eddsa')) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `EdDSA signature (${raw}) is not approved in CNSA 1.0 or CNSA 2.0.`,
      target
    };
  }

  if (
    !compact.includes('ecdsa') &&
    (compact.includes('dsawith') || compact.includes('withdsa') || /\bdsa\b/.test(s))
  ) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `DSA signature (${raw}) is disallowed in CNSA 1.0 and CNSA 2.0.`,
      target
    };
  }

  if (compact.includes('bls12') || compact.includes('bn254') || compact.includes('pairing')) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: 'Pairing-based signature algorithm is not approved in CNSA 1.0 or CNSA 2.0.',
      target
    };
  }

  // Classical ECDSA / RSA signatures: CNSA 1.0 requires SHA-384 or SHA-512
  const hasSha384Or512 = compact.includes('sha384') || compact.includes('sha512');
  const isEcdsaOrRsa = compact.includes('ecdsa') || compact.includes('rsa');

  if (isEcdsaOrRsa && hasSha384Or512) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'ECDSA/RSA with SHA-384/512 is approved for CNSA 1.0; migrate to ML-DSA-87 for CNSA 2.0.',
      target
    };
  }

  if (compact.includes('sha256') || compact.includes('sha1') || compact.includes('md5')) {
    return {
      category: 'certificate_signature',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Signature hash in (${raw}) is below CNSA minimum (requires SHA-384 or SHA-512).`,
      target
    };
  }

  return {
    category: 'certificate_signature',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `Signature algorithm (${raw}) is not approved in CNSA 1.0 or CNSA 2.0.`,
    target
  };
}

/**
 * Compute an overall CNSA 1.0 / 2.0 assessment for a full TLS scan.
 * When `supportedProtocols` or `supportedGroups` are provided, every accepted
 * protocol/group is evaluated so legacy fallbacks (e.g., TLS 1.0/1.1, P-256, X25519)
 * are flagged even if the default handshake negotiated a stronger option.
 */
export function assessCnsaCompliance(input: {
  tlsVersion?: string;
  cipher?: string;
  keyExchangeGroup?: string;
  supportedProtocols?: string[];
  supportedGroups?: string[];
  nowMs?: number;
  certificates: Array<{
    subject: string;
    publicKeyAlgorithm: string;
    signatureAlgorithm: string;
    validTo?: string;
  }>;
}): CnsaAssessment {
  const findings: CnsaFinding[] = [];

  // Protocols: evaluate all supported protocols if enumerated, else the default negotiated one
  const protocolsToCheck =
    input.supportedProtocols && input.supportedProtocols.length > 0
      ? Array.from(new Set(input.supportedProtocols))
      : [input.tlsVersion];

  for (const proto of protocolsToCheck) {
    findings.push(evaluateProtocol(proto));
  }

  // Key exchange groups: evaluate all supported groups if enumerated, else the default negotiated one
  const groupsToCheck =
    input.supportedGroups && input.supportedGroups.length > 0
      ? Array.from(new Set(input.supportedGroups))
      : [input.keyExchangeGroup];

  for (const group of groupsToCheck) {
    findings.push(evaluateKeyExchange(group));
  }

  findings.push(evaluateCipherSuite(input.cipher));

  const nowMs = input.nowMs ?? Date.now();
  input.certificates.forEach((cert, idx) => {
    const cnMatch = cert.subject.match(/CN\s*=\s*([^,]+)/);
    const label = `[${idx}] ${cnMatch ? cnMatch[1].trim() : cert.subject}`;
    findings.push(evaluateCertificateKey(cert.publicKeyAlgorithm, label));
    findings.push(evaluateCertificateSignature(cert.signatureAlgorithm, label));
    if (cert.validTo) {
      const expiresAt = Date.parse(cert.validTo);
      if (!Number.isNaN(expiresAt) && expiresAt < nowMs) {
        findings.push({
          category: 'certificate_signature',
          algorithm: `Expired Certificate (${cert.validTo})`,
          level: 'NON_COMPLIANT',
          reason: `Certificate expired on ${cert.validTo}.`,
          target: label
        });
      }
    }
  });

  const disallowedAlgorithms = Array.from(
    new Set(
      findings
        .filter((f) => f.level === 'NON_COMPLIANT')
        .map((f) => f.algorithm)
    )
  );

  let overallLevel: CnsaLevel = 'CNSA_2_0';
  if (findings.some((f) => f.level === 'NON_COMPLIANT')) {
    overallLevel = 'NON_COMPLIANT';
  } else if (findings.some((f) => f.level === 'UNKNOWN')) {
    overallLevel = 'UNKNOWN';
  } else if (findings.some((f) => f.level === 'CNSA_1_0')) {
    overallLevel = 'CNSA_1_0';
  }

  let summary = '';
  if (overallLevel === 'CNSA_2_0') {
    summary = 'All inspected TLS parameters and certificates meet NSA CNSA 2.0 post-quantum requirements.';
  } else if (overallLevel === 'CNSA_1_0') {
    summary = 'Meets NSA CNSA 1.0 classical requirements (P-384/P-521, RSA-3072+, AES-256, SHA-384), but has not yet migrated to CNSA 2.0 (ML-KEM-1024 / ML-DSA-87).';
  } else if (overallLevel === 'NON_COMPLIANT') {
    summary = `Uses ${disallowedAlgorithms.length} algorithm(s)/protocol(s) not approved in CNSA 1.0 or CNSA 2.0: ${disallowedAlgorithms.join(', ')}.`;
  } else {
    summary = 'Some cryptographic parameters could not be inspected; full CNSA compliance could not be verified.';
  }

  return {
    overallLevel,
    summary,
    findings,
    disallowedAlgorithms
  };
}

const SSH_PSEUDO_KEX = new Set([
  'ext-info-s',
  'ext-info-c',
  'kex-strict-s-v00@openssh.com',
  'kex-strict-c-v00@openssh.com'
]);

/**
 * Evaluate an SSH key exchange algorithm against CNSA 1.0 and CNSA 2.0.
 */
export function evaluateSshKex(alg: string): CnsaFinding {
  const raw = alg.trim();
  const a = normalize(raw);
  const compact = a.replace(/[^a-z0-9]/g, '');

  if (compact.includes('mlkem1024')) {
    if (compact.includes('25519') || compact.includes('nistp256') || compact.includes('sha256')) {
      return {
        category: 'key_exchange',
        algorithm: raw,
        level: 'NON_COMPLIANT',
        reason: 'Uses ML-KEM-1024, but paired with a non-CNSA curve or SHA-256 (CNSA requires P-384/P-521 and SHA-384/512).'
      };
    }
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'ML-KEM-1024 satisfies CNSA 2.0 post-quantum key establishment.'
    };
  }

  if (compact.includes('mlkem') || compact.includes('sntrup') || compact.includes('kyber')) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Post-quantum/hybrid SSH KEX (${raw}) is not CNSA 2.0 approved (CNSA 2.0 mandates ML-KEM-1024; excludes X25519/sntrup761/ML-KEM-768).`
    };
  }

  if (a.includes('ecdh-sha2-nistp384') || a.includes('ecdh-sha2-nistp521')) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'Approved for CNSA 1.0 classical ECDH (P-384/P-521); migrate to ML-KEM-1024 for CNSA 2.0.'
    };
  }

  if (
    a === 'diffie-hellman-group15-sha512' ||
    a === 'diffie-hellman-group16-sha512' ||
    a === 'diffie-hellman-group18-sha512'
  ) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'Diffie-Hellman >= 3072-bit with SHA-512 meets CNSA 1.0; migrate to ML-KEM-1024 for CNSA 2.0.'
    };
  }

  if (a.includes('curve25519') || a.includes('curve448') || a.includes('nistp256')) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Elliptic curve SSH KEX (${raw}) is not CNSA-approved (only P-384 or P-521 permitted in CNSA 1.0).`
    };
  }

  if (a.includes('diffie-hellman')) {
    return {
      category: 'key_exchange',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `Deprecated or sub-3072-bit Diffie-Hellman group / SHA-1/SHA-256 hash (${raw}) is not CNSA-approved.`
    };
  }

  return {
    category: 'key_exchange',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `SSH KEX (${raw}) is not on the CNSA 1.0 or CNSA 2.0 approved list.`
  };
}

/**
 * Evaluate an SSH server host key / signature algorithm against CNSA 1.0 and CNSA 2.0.
 */
export function evaluateSshHostKey(alg: string): CnsaFinding {
  const raw = alg.trim();
  const a = normalize(raw);
  const compact = a.replace(/[^a-z0-9]/g, '');

  if (compact.includes('mldsa87') || isLmsAlgorithm(a, compact) || compact.includes('xmss')) {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'Host key algorithm meets CNSA 2.0 post-quantum signature requirements.'
    };
  }

  if (a.includes('ecdsa-sha2-nistp384') || a.includes('ecdsa-sha2-nistp521')) {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'ECDSA with P-384/P-521 is approved for CNSA 1.0; migrate to ML-DSA-87 for CNSA 2.0.'
    };
  }

  if (a.startsWith('rsa-sha2-512')) {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'CNSA_1_0',
      reason: 'RSA with SHA-512 is CNSA 1.0 approved provided the RSA key is >= 3072 bits.'
    };
  }

  if (a.includes('ed25519') || a.includes('ed448')) {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `EdDSA (${raw}) is not approved in CNSA 1.0 or CNSA 2.0.`
    };
  }

  if (a.includes('ssh-dss') || /\bdss\b/.test(a)) {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `DSA (${raw}) is explicitly disallowed in CNSA 1.0 and CNSA 2.0.`
    };
  }

  if (a.includes('nistp256')) {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `ECDSA P-256 (${raw}) is not CNSA-approved (requires P-384 or P-521).`
    };
  }

  if (a.startsWith('rsa-sha2-256') || a === 'ssh-rsa') {
    return {
      category: 'host_key',
      algorithm: raw,
      level: 'NON_COMPLIANT',
      reason: `RSA host key signature (${raw}) uses SHA-256 or SHA-1 (CNSA requires SHA-384 or SHA-512).`
    };
  }

  return {
    category: 'host_key',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `SSH host key algorithm (${raw}) is not approved in CNSA 1.0 or CNSA 2.0.`
  };
}

/**
 * Evaluate an SSH symmetric cipher against CNSA 1.0 / 2.0.
 */
export function evaluateSshCipher(alg: string): CnsaFinding {
  const raw = alg.trim();
  const a = normalize(raw);

  if (a === 'aes256-gcm@openssh.com' || a === 'aes256-ctr') {
    return {
      category: 'cipher',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'AES-256 (GCM/CTR) is approved for both CNSA 1.0 and CNSA 2.0.'
    };
  }

  return {
    category: 'cipher',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `SSH cipher (${raw}) is not CNSA-approved (CNSA requires AES-256-GCM or AES-256-CTR).`
  };
}

/**
 * Evaluate an SSH MAC algorithm against CNSA 1.0 / 2.0.
 */
export function evaluateSshMac(alg: string): CnsaFinding {
  const raw = alg.trim();
  const a = normalize(raw);

  if (a.startsWith('hmac-sha2-512') || a.startsWith('hmac-sha2-384')) {
    return {
      category: 'mac',
      algorithm: raw,
      level: 'CNSA_2_0',
      reason: 'HMAC with SHA-384/512 is approved for both CNSA 1.0 and CNSA 2.0.'
    };
  }

  return {
    category: 'mac',
    algorithm: raw,
    level: 'NON_COMPLIANT',
    reason: `SSH MAC (${raw}) is not CNSA-approved (requires SHA-384 or SHA-512).`
  };
}

/**
 * Compute an overall CNSA 1.0 / 2.0 assessment for an SSH KEXINIT scan.
 */
export function assessSshCnsaCompliance(input: {
  kexAlgorithms: string[];
  hostKeyAlgorithms: string[];
  ciphers: string[];
  macs: string[];
}): CnsaAssessment {
  const findings: CnsaFinding[] = [];

  for (const kex of input.kexAlgorithms) {
    if (SSH_PSEUDO_KEX.has(kex.toLowerCase())) continue;
    findings.push(evaluateSshKex(kex));
  }
  for (const hk of input.hostKeyAlgorithms) {
    findings.push(evaluateSshHostKey(hk));
  }
  for (const cipher of input.ciphers) {
    findings.push(evaluateSshCipher(cipher));
  }
  for (const mac of input.macs) {
    findings.push(evaluateSshMac(mac));
  }

  const disallowedAlgorithms = Array.from(
    new Set(findings.filter((f) => f.level === 'NON_COMPLIANT').map((f) => f.algorithm))
  );

  let overallLevel: CnsaLevel = 'CNSA_2_0';
  if (findings.length === 0) {
    overallLevel = 'UNKNOWN';
  } else if (findings.some((f) => f.level === 'NON_COMPLIANT')) {
    overallLevel = 'NON_COMPLIANT';
  } else if (findings.some((f) => f.level === 'CNSA_1_0')) {
    overallLevel = 'CNSA_1_0';
  }

  let summary = '';
  if (overallLevel === 'CNSA_2_0') {
    summary = 'All advertised SSH algorithms meet NSA CNSA 2.0 requirements.';
  } else if (overallLevel === 'CNSA_1_0') {
    summary = 'Advertised SSH algorithms meet NSA CNSA 1.0 classical requirements, but have not yet migrated exclusively to CNSA 2.0.';
  } else if (overallLevel === 'NON_COMPLIANT') {
    summary = `SSH server advertises ${disallowedAlgorithms.length} algorithm(s) not approved in CNSA 1.0 or CNSA 2.0.`;
  } else {
    summary = 'SSH algorithms could not be evaluated.';
  }

  return {
    overallLevel,
    summary,
    findings,
    disallowedAlgorithms
  };
}

export const DNSSEC_ALGORITHM_NAMES: Record<number, string> = {
  1: 'RSAMD5',
  3: 'DSA',
  5: 'RSASHA1',
  6: 'DSA-NSEC3-SHA1',
  7: 'RSASHA1-NSEC3-SHA1',
  8: 'RSASHA256',
  10: 'RSASHA512',
  12: 'ECC-GOST',
  13: 'ECDSAP256SHA256',
  14: 'ECDSAP384SHA384',
  15: 'ED25519',
  16: 'ED448',
  17: 'SM2SM3',
  23: 'ECC-GOST12',
  253: 'PRIVATEDNS',
  254: 'PRIVATEOID'
};

export const DNSSEC_DIGEST_NAMES: Record<number, string> = {
  1: 'SHA-1',
  2: 'SHA-256',
  3: 'GOST R 34.11-94',
  4: 'SHA-384'
};

/**
 * Evaluate a DNSSEC DNSKEY or RRSIG algorithm against CNSA 1.0 and CNSA 2.0.
 */
export function evaluateDnssecAlgorithm(
  algId: number,
  category: 'dnskey' | 'rrsig' = 'dnskey',
  keyBits?: number | null,
  target?: string
): CnsaFinding {
  const baseName = DNSSEC_ALGORITHM_NAMES[algId] || `ALG-${algId}`;
  const display = keyBits ? `${baseName} (${keyBits}-bit)` : baseName;

  // CNSA 1.0: ECDSA P-384 with SHA-384
  if (algId === 14) {
    return {
      category,
      algorithm: display,
      level: 'CNSA_1_0',
      reason: 'ECDSAP384SHA384 meets CNSA 1.0 classical requirements; awaiting standardized IETF PQC DNSSEC for CNSA 2.0.',
      target
    };
  }

  // CNSA 1.0: RSA-SHA512 >= 3072 bits
  if (algId === 10) {
    if (keyBits !== undefined && keyBits !== null) {
      if (keyBits >= 3072) {
        return {
          category,
          algorithm: display,
          level: 'CNSA_1_0',
          reason: `RSASHA512 (${keyBits}-bit) meets CNSA 1.0 (>= 3072-bit RSA + SHA-512); awaiting standardized PQC DNSSEC for CNSA 2.0.`,
          target
        };
      }
      return {
        category,
        algorithm: display,
        level: 'NON_COMPLIANT',
        reason: `RSASHA512 key size (${keyBits}-bit) is below the CNSA 1.0 minimum of 3072 bits.`,
        target
      };
    }
    return {
      category,
      algorithm: display,
      level: 'CNSA_1_0',
      reason: 'RSASHA512 signature meets CNSA 1.0 provided the signing RSA key is >= 3072 bits.',
      target
    };
  }

  if (algId === 13) {
    return {
      category,
      algorithm: display,
      level: 'NON_COMPLIANT',
      reason: 'ECDSAP256SHA256 uses P-256 and SHA-256 (CNSA 1.0 requires P-384 + SHA-384).',
      target
    };
  }

  if (algId === 15 || algId === 16) {
    return {
      category,
      algorithm: display,
      level: 'NON_COMPLIANT',
      reason: `EdDSA (${baseName}) is not approved in CNSA 1.0 or CNSA 2.0.`,
      target
    };
  }

  if (algId === 8) {
    return {
      category,
      algorithm: display,
      level: 'NON_COMPLIANT',
      reason: 'RSASHA256 uses SHA-256 (CNSA requires SHA-384 or SHA-512 and >= 3072-bit RSA).',
      target
    };
  }

  if (algId === 3 || algId === 6) {
    return {
      category,
      algorithm: display,
      level: 'NON_COMPLIANT',
      reason: `DSA (${baseName}) is explicitly disallowed in CNSA 1.0 and CNSA 2.0.`,
      target
    };
  }

  if (algId === 1 || algId === 5 || algId === 7) {
    return {
      category,
      algorithm: display,
      level: 'NON_COMPLIANT',
      reason: `Deprecated hash/algorithm (${baseName}) using MD5/SHA-1 is prohibited in CNSA 1.0 and CNSA 2.0.`,
      target
    };
  }

  return {
    category,
    algorithm: display,
    level: 'NON_COMPLIANT',
    reason: `DNSSEC algorithm (${display}) is not on the CNSA 1.0 or CNSA 2.0 approved list.`,
    target
  };
}

/**
 * Evaluate a DNSSEC DS record digest type against CNSA 1.0 / 2.0.
 */
export function evaluateDnssecDigest(digestType: number, target?: string): CnsaFinding {
  const name = DNSSEC_DIGEST_NAMES[digestType] || `DIGEST-${digestType}`;

  if (digestType === 4) {
    return {
      category: 'ds_digest',
      algorithm: `DS ${name}`,
      level: 'CNSA_2_0',
      reason: 'SHA-384 DS digest is approved for both CNSA 1.0 and CNSA 2.0.',
      target
    };
  }

  if (digestType === 2) {
    return {
      category: 'ds_digest',
      algorithm: `DS ${name}`,
      level: 'NON_COMPLIANT',
      reason: 'SHA-256 DS digest is below CNSA minimum (CNSA requires SHA-384, Digest Type 4).',
      target
    };
  }

  return {
    category: 'ds_digest',
    algorithm: `DS ${name}`,
    level: 'NON_COMPLIANT',
    reason: `Deprecated or unapproved DS digest (${name}); CNSA requires SHA-384 (Digest Type 4).`,
    target
  };
}

/**
 * Compute an overall CNSA 1.0 / 2.0 assessment for a DNSSEC scan.
 */
export function assessDnssecCnsaCompliance(input: {
  signed: boolean;
  dnskeys: Array<{ keyTag: number; role: string; algorithmId: number; keyBits?: number | null }>;
  dsRecords: Array<{ keyTag: number; algorithmId: number; digestType: number }>;
  rrsigs: Array<{ typeCovered: string; algorithmId: number; expired: boolean }>;
}): CnsaAssessment {
  const findings: CnsaFinding[] = [];

  if (!input.signed || input.dnskeys.length === 0) {
    return {
      overallLevel: 'NON_COMPLIANT',
      summary: 'Zone is not signed with DNSSEC (no DNSKEY records found).',
      findings: [
        {
          category: 'dnskey',
          algorithm: 'Unsigned Zone',
          level: 'NON_COMPLIANT',
          reason: 'DNSSEC is not enabled for this domain; DNS responses lack cryptographic authentication.'
        }
      ],
      disallowedAlgorithms: ['Unsigned Zone']
    };
  }

  for (const key of input.dnskeys) {
    findings.push(
      evaluateDnssecAlgorithm(key.algorithmId, 'dnskey', key.keyBits, `${key.role} #${key.keyTag}`)
    );
  }

  if (input.dsRecords.length === 0) {
    findings.push({
      category: 'ds_digest',
      algorithm: 'Missing DS Record',
      level: 'NON_COMPLIANT',
      reason: 'Zone publishes DNSKEY records but has no DS record at the parent zone (incomplete chain of trust).'
    });
  } else {
    for (const ds of input.dsRecords) {
      findings.push(evaluateDnssecDigest(ds.digestType, `DS #${ds.keyTag}`));
    }
  }

  for (const sig of input.rrsigs) {
    if (sig.expired) {
      findings.push({
        category: 'rrsig',
        algorithm: `${DNSSEC_ALGORITHM_NAMES[sig.algorithmId] || `ALG-${sig.algorithmId}`} (Expired)`,
        level: 'NON_COMPLIANT',
        reason: `RRSIG covering ${sig.typeCovered} has expired.`,
        target: `RRSIG ${sig.typeCovered}`
      });
    } else {
      findings.push(evaluateDnssecAlgorithm(sig.algorithmId, 'rrsig', undefined, `RRSIG ${sig.typeCovered}`));
    }
  }

  const disallowedAlgorithms = Array.from(
    new Set(findings.filter((f) => f.level === 'NON_COMPLIANT').map((f) => f.algorithm))
  );

  let overallLevel: CnsaLevel = 'CNSA_2_0';
  if (findings.some((f) => f.level === 'NON_COMPLIANT')) {
    overallLevel = 'NON_COMPLIANT';
  } else if (findings.some((f) => f.level === 'CNSA_1_0')) {
    overallLevel = 'CNSA_1_0';
  }

  let summary = '';
  if (overallLevel === 'CNSA_2_0') {
    summary = 'DNSSEC records meet NSA CNSA 2.0 requirements.';
  } else if (overallLevel === 'CNSA_1_0') {
    summary = 'DNSSEC zone meets NSA CNSA 1.0 classical requirements (ECDSAP384SHA384 / RSA-3072+ SHA-512 + SHA-384 DS).';
  } else {
    summary = `DNSSEC zone has ${disallowedAlgorithms.length} non-CNSA finding(s): ${disallowedAlgorithms.join(', ')}.`;
  }

  return {
    overallLevel,
    summary,
    findings,
    disallowedAlgorithms
  };
}

/**
 * CNSA assessment for an endpoint that responded in plaintext (no TLS/encryption).
 */
export function assessNoEncryptionCnsa(detail?: string): CnsaAssessment {
  return {
    overallLevel: 'NON_COMPLIANT',
    summary: 'Endpoint responded without TLS encryption (plaintext). All traffic is exposed in cleartext.',
    findings: [
      {
        category: 'protocol',
        algorithm: 'Plaintext (No Encryption)',
        level: 'NON_COMPLIANT',
        reason:
          detail ||
          'Target port accepted a TCP connection but did not negotiate TLS encryption. Enable TLS 1.3 with CNSA-approved algorithms.'
      }
    ],
    disallowedAlgorithms: ['Plaintext (No Encryption)']
  };
}
