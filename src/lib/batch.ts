import type { ScanProtocol, ScanResult } from './scanner';
import { validateHost } from './security.ts';

export interface BatchTarget {
  host: string;
  port: number;
  protocol?: ScanProtocol;
  label?: string;
}

/**
 * Normalize a host or URL string into a clean hostname, optional port, and protocol.
 */
export function normalizeTargetInput(
  rawHost: string,
  fallbackPort = 443,
  explicitProtocol?: ScanProtocol
): BatchTarget | null {
  let cleaned = rawHost.trim().replace(/^["']|["']$/g, '').trim();
  if (!cleaned || cleaned.startsWith('#')) return null;

  let protocol: ScanProtocol | undefined = explicitProtocol;
  let port = fallbackPort;

  try {
    if (cleaned.includes('://')) {
      const parsed = new URL(cleaned);
      if (parsed.protocol === 'ssh:') {
        protocol = 'ssh';
        if (fallbackPort === 443) port = 22;
      } else if (parsed.protocol === 'dnssec:' || parsed.protocol === 'dns:') {
        protocol = 'dnssec';
        if (fallbackPort === 443) port = 53;
      } else if (parsed.protocol === 'dot:') {
        protocol = 'dot';
        if (fallbackPort === 443) port = 853;
      } else if (parsed.protocol === 'doh:') {
        protocol = 'doh';
        if (fallbackPort === 443) port = 443;
      } else if (parsed.protocol === 'ftps:') {
        protocol = 'ftps';
        if (fallbackPort === 443) port = 21;
      } else if (parsed.protocol === 'ftps-implicit:') {
        protocol = 'ftps-implicit';
        if (fallbackPort === 443) port = 990;
      } else if (parsed.protocol === 'smtp:') {
        protocol = 'smtp';
        if (fallbackPort === 443) port = 587;
      } else if (parsed.protocol === 'smtps:') {
        protocol = 'smtps';
        if (fallbackPort === 443) port = 465;
      }
      cleaned = parsed.hostname;
      if (parsed.port) {
        const parsedPort = parseInt(parsed.port, 10);
        if (!isNaN(parsedPort) && parsedPort > 0 && parsedPort <= 65535) {
          port = parsedPort;
        }
      }
    } else {
      // Strip path if present
      if (cleaned.includes('/')) {
        cleaned = cleaned.split('/')[0];
      }
      // Handle host:port
      const colonIdx = cleaned.lastIndexOf(':');
      if (colonIdx > 0 && !cleaned.includes(']')) {
        const possiblePort = parseInt(cleaned.slice(colonIdx + 1), 10);
        if (!isNaN(possiblePort) && possiblePort > 0 && possiblePort <= 65535) {
          port = possiblePort;
          cleaned = cleaned.slice(0, colonIdx);
        }
      }
    }
  } catch {
    // Keep best-effort cleaned string
  }

  const validated = validateHost(cleaned);
  if (!validated) return null;
  cleaned = validated;

  const defaultPort =
    protocol === 'ssh'
      ? 22
      : protocol === 'dnssec'
        ? 53
        : protocol === 'dot'
          ? 853
          : protocol === 'ftps'
            ? 21
            : protocol === 'ftps-implicit'
              ? 990
              : protocol === 'smtp'
                ? 587
                : protocol === 'smtps'
                  ? 465
                  : 443;
  const validPort = Number.isInteger(port) && port > 0 && port <= 65535 ? port : defaultPort;
  const result: BatchTarget = { host: cleaned, port: validPort };
  if (protocol) result.protocol = protocol;
  return result;
}

/**
 * Split a single CSV line respecting double-quoted values.
 */
function splitCsvLine(line: string): string[] {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current.trim());
  return fields;
}

/**
 * Parse a CSV containing target locations/hostnames and optional ports.
 * Supports headers such as `host,port`, `location,port`, `url,port,label` or headerless rows.
 */
export function parseTargetsCsv(csvText: string): BatchTarget[] {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));

  if (lines.length === 0) return [];

  let hostCol = 0;
  let portCol = 1;
  let labelCol = -1;
  let protocolCol = -1;
  let startIdx = 0;

  const firstCols = splitCsvLine(lines[0]).map((c) => c.toLowerCase().replace(/[^a-z0-9]/g, ''));
  const hasHeader = firstCols.some((c) =>
    ['host', 'hostname', 'url', 'location', 'target', 'domain', 'site', 'ip', 'port', 'protocol'].includes(c)
  );

  if (hasHeader) {
    startIdx = 1;
    const foundHost = firstCols.findIndex((c) =>
      ['host', 'hostname', 'url', 'location', 'target', 'domain', 'site', 'ip'].includes(c)
    );
    const foundPort = firstCols.findIndex((c) => ['port', 'networkport', 'portnumber'].includes(c));
    const foundLabel = firstCols.findIndex((c) => ['label', 'name', 'system', 'description'].includes(c));
    const foundProto = firstCols.findIndex((c) => ['protocol', 'proto', 'type'].includes(c));

    hostCol = foundHost >= 0 ? foundHost : 0;
    portCol = foundPort >= 0 ? foundPort : 1;
    labelCol = foundLabel;
    protocolCol = foundProto;
  }

  const seen = new Set<string>();
  const targets: BatchTarget[] = [];

  for (let i = startIdx; i < lines.length; i++) {
    const cols = splitCsvLine(lines[i]);
    const rawHost = cols[hostCol];
    if (!rawHost) continue;

    const rawProto = protocolCol >= 0 && cols[protocolCol] ? cols[protocolCol].toLowerCase().trim() : '';
    const explicitProtocol: ScanProtocol | undefined =
      rawProto === 'ssh'
        ? 'ssh'
        : rawProto === 'dnssec' || rawProto === 'dns'
          ? 'dnssec'
          : rawProto === 'dot'
            ? 'dot'
            : rawProto === 'doh'
              ? 'doh'
              : rawProto === 'ftps' || rawProto === 'ftp' || rawProto === 'ftps-explicit'
                ? 'ftps'
                : rawProto === 'ftps-implicit'
                  ? 'ftps-implicit'
                  : rawProto === 'smtp' || rawProto === 'smtp-starttls'
                    ? 'smtp'
                    : rawProto === 'smtps'
                      ? 'smtps'
                      : rawProto === 'tls' || rawProto === 'https'
                        ? 'tls'
                        : undefined;

    const rawPort = portCol >= 0 && cols[portCol] ? parseInt(cols[portCol], 10) : NaN;
    const defaultPort =
      explicitProtocol === 'ssh'
        ? 22
        : explicitProtocol === 'dnssec'
          ? 53
          : explicitProtocol === 'dot'
            ? 853
            : explicitProtocol === 'ftps'
              ? 21
              : explicitProtocol === 'ftps-implicit'
                ? 990
                : explicitProtocol === 'smtp'
                  ? 587
                  : explicitProtocol === 'smtps'
                    ? 465
                    : 443;
    const explicitPort = !isNaN(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : defaultPort;

    const normalized = normalizeTargetInput(rawHost, explicitPort, explicitProtocol);
    if (!normalized) continue;

    if (!isNaN(rawPort) && rawPort > 0 && rawPort <= 65535) {
      normalized.port = rawPort;
    }

    if (labelCol >= 0 && cols[labelCol]) {
      normalized.label = cols[labelCol];
    }

    const key = `${normalized.protocol || 'tls'}://${normalized.host.toLowerCase()}:${normalized.port}`;
    if (!seen.has(key)) {
      seen.add(key);
      targets.push(normalized);
    }
  }

  return targets;
}

/**
 * Parse a quick multi-site input (comma, semicolon, or newline separated).
 */
export function parseMultiSiteInput(input: string, defaultPort = 443): BatchTarget[] {
  const tokens = input
    .split(/[\r\n,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  const seen = new Set<string>();
  const targets: BatchTarget[] = [];

  for (const token of tokens) {
    const normalized = normalizeTargetInput(token, defaultPort);
    if (!normalized) continue;
    const key = `${normalized.host.toLowerCase()}:${normalized.port}`;
    if (!seen.has(key)) {
      seen.add(key);
      targets.push(normalized);
    }
  }

  return targets;
}

/**
 * Escape a value for RFC 4180 CSV output and neutralize spreadsheet formula injection.
 */
export function csvEscape(value: unknown): string {
  let str = value === undefined || value === null ? '' : String(value);
  // Neutralize Excel/Calc formula prefixes (=, +, -, @, tab, CR) even after leading whitespace
  if (/^[\t\r]/.test(str) || /^\s*[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export interface BatchSummary {
  total: number;
  succeeded: number;
  failed: number;
  quantumReady: number;
  hybrid: number;
  classicOnly: number;
  noEncryption: number;
  cnsa2: number;
  cnsa1: number;
  cnsaNonCompliant: number;
}

export function summarizeBatchResults(results: ScanResult[]): BatchSummary {
  const summary: BatchSummary = {
    total: results.length,
    succeeded: 0,
    failed: 0,
    quantumReady: 0,
    hybrid: 0,
    classicOnly: 0,
    noEncryption: 0,
    cnsa2: 0,
    cnsa1: 0,
    cnsaNonCompliant: 0
  };

  for (const r of results) {
    if (!r.success) {
      summary.failed++;
      continue;
    }
    summary.succeeded++;
    if (r.isEncrypted === false) summary.noEncryption++;
    else if (r.isQuantumReady) summary.quantumReady++;
    else if (r.isHybrid) summary.hybrid++;
    else summary.classicOnly++;

    if (r.cnsa?.overallLevel === 'CNSA_2_0') summary.cnsa2++;
    else if (r.cnsa?.overallLevel === 'CNSA_1_0') summary.cnsa1++;
    else if (r.cnsa?.overallLevel === 'NON_COMPLIANT') summary.cnsaNonCompliant++;
  }

  return summary;
}

/**
 * Export scan results as a structured JSON report string.
 */
export function exportResultsToJson(results: ScanResult[]): string {
  return JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      summary: summarizeBatchResults(results),
      results
    },
    null,
    2
  );
}

/**
 * Export scan results as an inventory CSV report string.
 */
export function exportResultsToCsv(results: ScanResult[]): string {
  const headers = [
    'host',
    'port',
    'status',
    'pqc_readiness',
    'cnsa_level',
    'tls_version',
    'supported_protocols',
    'cipher',
    'key_exchange_group',
    'supported_groups',
    'leaf_cert_subject',
    'leaf_cert_key_alg',
    'leaf_cert_sig_alg',
    'disallowed_algorithms',
    'error'
  ];

  const rows = results.map((r) => {
    const pqcReadiness = !r.success
      ? 'ERROR'
      : r.isEncrypted === false
        ? 'NO_ENCRYPTION'
        : r.isQuantumReady
          ? 'QUANTUM_READY'
          : r.isHybrid
            ? 'PQC_HYBRID'
            : 'CLASSIC_ONLY';

    const supportedProtocols = (r.protocolSupport || [])
      .filter((p) => p.status === 'supported')
      .map((p) => p.version)
      .join('; ');

    const supportedGroups = r.ssh
      ? r.ssh.kexAlgorithms.join('; ')
      : r.dnssec
        ? r.dnssec.dnskeys.map((k) => `${k.role}:${k.algorithmName}${k.keyBits ? `(${k.keyBits})` : ''}`).join('; ')
        : (r.groupSupport || [])
            .filter((g) => g.status === 'supported')
            .map((g) => g.group)
            .join('; ');

    const leaf = r.certificates?.[0];
    const disallowed = (r.cnsa?.disallowedAlgorithms || []).join('; ');

    return [
      r.host,
      r.port,
      r.success ? 'OK' : 'FAILED',
      pqcReadiness,
      r.cnsa?.overallLevel || 'UNKNOWN',
      r.tlsVersion || '',
      supportedProtocols,
      r.cipher || '',
      r.keyExchangeGroup || '',
      supportedGroups,
      leaf?.subject || (r.ssh ? r.ssh.banner : ''),
      leaf?.publicKeyAlgorithm || (r.ssh ? r.ssh.hostKeyAlgorithms.join('; ') : ''),
      leaf?.signatureAlgorithm || '',
      disallowed,
      r.error || ''
    ]
      .map(csvEscape)
      .join(',');
  });

  return [headers.join(','), ...rows].join('\n');
}
