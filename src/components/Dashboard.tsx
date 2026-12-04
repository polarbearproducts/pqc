import React, { useState, useEffect } from 'react';
import type { CnsaAssessment, CnsaLevel } from '../lib/cnsa';
import type { GroupProbeResult, ProtocolProbeResult, ScanResult } from '../lib/scanner';
import {
  exportResultsToCsv,
  exportResultsToJson,
  parseMultiSiteInput,
  parseTargetsCsv,
  summarizeBatchResults,
  type BatchSummary,
  type BatchTarget
} from '../lib/batch';

function triggerDownload(content: string, filename: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function getCnsaBadge(level?: CnsaLevel): { label: string; className: string } {
  switch (level) {
    case 'CNSA_2_0':
      return { label: 'CNSA 2.0', className: 'badge-success' };
    case 'CNSA_1_0':
      return { label: 'CNSA 1.0', className: 'badge-cyan' };
    case 'NON_COMPLIANT':
      return { label: 'NON-CNSA', className: 'badge-error' };
    default:
      return { label: 'UNKNOWN', className: 'badge-warning' };
  }
}

function formatCategoryLabel(category: string): string {
  switch (category) {
    case 'protocol':
      return 'TLS Protocol';
    case 'key_exchange':
      return 'Key Establishment';
    case 'cipher':
      return 'Cipher Suite';
    case 'mac':
      return 'SSH MAC';
    case 'host_key':
      return 'SSH Host Key';
    case 'dnskey':
      return 'DNSKEY';
    case 'ds_digest':
      return 'DS Digest';
    case 'rrsig':
      return 'RRSIG';
    case 'certificate_key':
      return 'Cert Public Key';
    case 'certificate_signature':
      return 'Cert Signature';
    default:
      return category;
  }
}

export default function Dashboard() {
  // Scan mode
  const [scanMode, setScanMode] = useState<'single' | 'batch'>('single');

  // Single scan inputs
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  const [scanProtocol, setScanProtocol] = useState<
    'tls' | 'ssh' | 'dnssec' | 'dot' | 'doh' | 'ftps' | 'ftps-implicit' | 'smtp' | 'smtps'
  >('tls');
  const [dnsResolver, setDnsResolver] = useState('');

  // Batch scan inputs & results
  const [batchText, setBatchText] = useState('');
  const [csvFileName, setCsvFileName] = useState<string | null>(null);
  const [batchResults, setBatchResults] = useState<ScanResult[]>([]);
  const [batchSummary, setBatchSummary] = useState<BatchSummary | null>(null);

  // States
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  
  // Browser check state
  const [browserInfo, setBrowserInfo] = useState({
    name: 'Unknown',
    version: 0,
    isPqcReady: false,
    reason: 'Checking browser capabilities...'
  });

  // Env check state
  const [serverMode, setServerMode] = useState('Standalone (Node.js)');

  useEffect(() => {
    // Determine browser capability
    const ua = navigator.userAgent;
    let name = 'Unknown';
    let version = 0;
    let isPqcReady = false;
    let reason = '';

    const chromeMatch = ua.match(/Chrom(e|ium)\/([0-9]+)\./);
    const firefoxMatch = ua.match(/Firefox\/([0-9]+)\./);
    const edgeMatch = ua.match(/Edg\/([0-9]+)\./);
    const safariMatch = ua.match(/Version\/([0-9\.]+).*Safari/);

    if (edgeMatch) {
      name = 'Microsoft Edge';
      version = parseInt(edgeMatch[1], 10);
      isPqcReady = version >= 131;
      reason = isPqcReady 
        ? 'Supports hybrid key exchange X25519MLKEM768 by default.' 
        : 'PQC hybrid key agreement requires Edge v131 or newer.';
    } else if (chromeMatch) {
      name = 'Google Chrome';
      version = parseInt(chromeMatch[2], 10);
      isPqcReady = version >= 131;
      reason = isPqcReady 
        ? 'Supports hybrid key exchange X25519MLKEM768 by default.' 
        : 'PQC hybrid key agreement requires Chrome v131 or newer.';
    } else if (firefoxMatch) {
      name = 'Mozilla Firefox';
      version = parseInt(firefoxMatch[1], 10);
      isPqcReady = version >= 132;
      reason = isPqcReady 
        ? 'Supports hybrid key exchange X25519MLKEM768 by default.' 
        : 'PQC hybrid key agreement requires Firefox v132 or newer.';
    } else if (safariMatch) {
      name = 'Apple Safari';
      version = parseFloat(safariMatch[1]);
      isPqcReady = false;
      reason = 'Safari does not yet enable PQC key agreement by default.';
    } else {
      name = 'Legacy Browser';
      isPqcReady = false;
      reason = 'Browser capabilities could not be verified.';
    }

    setBrowserInfo({ name, version, isPqcReady, reason });

    // Check backend runtime environment
    if (window.location.hostname.includes('vercel.app')) {
      setServerMode('Vercel Serverless Function');
    }
  }, []);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!host) {
      setError('Please specify a target hostname or IP address.');
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    // Normalize host: strip https:// and paths if user paste url
    let targetHost = host.trim();
    try {
      if (targetHost.includes('://')) {
        const parsed = new URL(targetHost);
        targetHost = parsed.hostname;
      } else if (targetHost.includes('/')) {
        targetHost = targetHost.split('/')[0];
      }
      
      // Separate port if hostname has it (e.g. host:8080)
      if (targetHost.includes(':')) {
        const parts = targetHost.split(':');
        targetHost = parts[0];
      }
    } catch (e) {
      // Fallback if URL parsing fails
    }

    try {
      const response = await fetch(`/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          host: targetHost,
          port: parseInt(port, 10),
          protocol: scanProtocol,
          ...(scanProtocol === 'dnssec' && dnsResolver.trim() ? { resolver: dnsResolver.trim() } : {})
        })
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Server returned an error');
      }
      if (data.success === false) {
        throw new Error(data.error || 'Target scan failed');
      }

      setResult(data);
    } catch (err: any) {
      setError(err.message || 'Failed to complete TLS socket audit.');
    } finally {
      setLoading(false);
    }
  };

  const handleCsvFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setCsvFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setBatchText(text);
    };
    reader.readAsText(file);
  };

  const handleDownloadSampleCsv = () => {
    const sample = [
      'location,port,protocol,label',
      'cloudflare.com,443,tls,Public PQC Edge',
      'cloudflare.com,53,dnssec,Cloudflare DNSSEC Zone',
      '1.1.1.1,853,dot,Cloudflare DoT Resolver',
      'dns.google,443,doh,Google DoH Resolver',
      'test.rebex.net,21,ftps,Public Explicit FTPS',
      'smtp.gmail.com,587,smtp,Gmail SMTP STARTTLS',
      'smtp.gmail.com,465,smtps,Gmail SMTPS Implicit',
      'github.com,22,ssh,GitHub SSH Endpoint',
      'internal-app.corp.local,8443,tls,Internal Portal'
    ].join('\n');
    triggerDownload(sample, 'pqc-targets-sample.csv', 'text/csv;charset=utf-8;');
  };

  const handleBatchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!batchText.trim()) {
      setError('Enter multiple hostnames/URLs or upload a CSV file first.');
      return;
    }

    const parsedTargets: BatchTarget[] =
      csvFileName || batchText.includes(',') && batchText.includes('\n')
        ? parseTargetsCsv(batchText)
        : parseMultiSiteInput(batchText, 443);

    if (parsedTargets.length === 0) {
      setError('No valid hostnames or URLs could be parsed from the input.');
      return;
    }

    setLoading(true);
    setError(null);
    setBatchResults([]);
    setBatchSummary(null);
    setResult(null);

    try {
      const response = await fetch('/api/batch-scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targets: parsedTargets })
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || 'Batch scan failed');
      }

      setBatchResults(data.results || []);
      setBatchSummary(data.summary || summarizeBatchResults(data.results || []));
      if (data.results?.length > 0) {
        setResult(data.results[0]);
      }
    } catch (err: any) {
      setError(err.message || 'Failed to complete batch audit.');
    } finally {
      setLoading(false);
    }
  };

  const handleExport = (format: 'json' | 'csv', items: ScanResult[]) => {
    if (items.length === 0) return;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    if (format === 'json') {
      triggerDownload(exportResultsToJson(items), `pqc-cnsa-report-${stamp}.json`, 'application/json');
    } else {
      triggerDownload(exportResultsToCsv(items), `pqc-cnsa-report-${stamp}.csv`, 'text/csv;charset=utf-8;');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
      
      {/* HEADER SECTION */}
      <header style={{ borderBottom: '1px solid var(--border-color)', paddingBottom: '1.5rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h1 style={{ fontSize: '1.8rem', display: 'flex', alignItems: 'center', gap: '0.75rem', fontFamily: 'var(--font-mono)' }}>
            <span style={{ color: 'var(--cyan-accent)' }}>&gt;</span> PQC_AUDIT_PLATFORM
            <span className="cursor-blink" style={{ color: 'var(--cyan-accent)' }}>_</span>
          </h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', marginTop: '0.25rem' }}>
            NIST Post-Quantum Cryptography Preparedness Inspection Tool
          </p>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <span className="badge badge-cyan">SYSTEM ACTIVE</span>
          <span className="badge badge-violet">{serverMode}</span>
        </div>
      </header>

      {/* SYSTEM STATUS CARDS */}
      <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1.5rem' }}>
        
        {/* Browser PQC Check */}
        <div className={`cyber-card ${browserInfo.isPqcReady ? 'glow-cyan' : 'glow-violet'}`}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1rem' }}>
            <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>LOCAL_BROWSER_STATUS</h3>
            <span className={`badge ${browserInfo.isPqcReady ? 'badge-success' : 'badge-warning'}`}>
              {browserInfo.isPqcReady ? 'Quantum Ready' : 'Classic TLS'}
            </span>
          </div>
          <div style={{ fontSize: '1.25rem', fontWeight: 'bold', marginBottom: '0.5rem' }}>
            {browserInfo.name} <span style={{ color: 'var(--text-secondary)', fontSize: '1rem' }}>v{browserInfo.version}</span>
          </div>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', lineHeight: '1.4' }}>
            {browserInfo.reason}
          </p>
        </div>

        {/* Audit Instructions */}
        <div className="cyber-card">
          <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '1rem' }}>AUDIT_MATRIX</h3>
          <ul style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', paddingLeft: '1.2rem', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
            <li>Checks if remote server supports TLS 1.3 and inspects hybrid groups (e.g. <b>ML-KEM</b>).</li>
            <li>Evaluates key exchange, ciphers, and certificates against <b>NSA CNSA 1.0 &amp; 2.0</b> rules.</li>
            <li>Flags disallowed algorithms (e.g. <b>P-256, X25519, DSA, EdDSA, RSA &lt; 3072, SHA-256</b>).</li>
          </ul>
        </div>

        {/* PQC Word Cloud Graphic Card */}
        <div className="cyber-card" style={{ display: 'flex', padding: '0.75rem' }}>
          <div style={{ position: 'relative', borderRadius: '8px', overflow: 'hidden', border: '1px solid var(--border-color)', width: '100%', height: '100%', minHeight: '180px' }}>
            <img 
              src="/pqc_word_cloud.jpg" 
              alt="Post-Quantum Cryptography Word Cloud Padlock" 
              style={{ width: '100%', height: '100%', objectFit: 'cover', opacity: 0.85, transition: 'opacity 0.3s' }} 
              onMouseEnter={(e) => e.currentTarget.style.opacity = '1'}
              onMouseLeave={(e) => e.currentTarget.style.opacity = '0.85'}
            />
          </div>
        </div>
      </section>

      {/* SCANNING CONTROL CONTAINER */}
      <section className="cyber-card glow-cyan" style={{ padding: '2rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem', marginBottom: '1.5rem' }}>
          <h2 style={{ fontSize: '1.25rem', fontFamily: 'var(--font-mono)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <span style={{ color: 'var(--cyan-accent)' }}>■</span> INITIATE_AUDIT_PROBE
          </h2>

          {/* Mode Toggle */}
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              type="button"
              onClick={() => { setScanMode('single'); setError(null); }}
              className={`btn ${scanMode === 'single' ? 'btn-primary' : 'btn-secondary'}`}
              style={{ padding: '0.45rem 0.9rem', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}
            >
              SINGLE TARGET
            </button>
            <button
              type="button"
              onClick={() => { setScanMode('batch'); setError(null); }}
              className={`btn ${scanMode === 'batch' ? 'btn-primary' : 'btn-secondary'}`}
              style={{ padding: '0.45rem 0.9rem', fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}
            >
              MULTI-SITE / CSV BATCH
            </button>
          </div>
        </div>

        {scanMode === 'single' ? (
          <form onSubmit={handleScan} style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', alignItems: 'flex-end' }}>
            <div style={{ width: '215px' }} className="form-group">
              <label className="form-label">PROTOCOL</label>
              <select
                className="input-field input-field-mono"
                value={scanProtocol}
                onChange={(e) => {
                  const val = e.target.value;
                  const next:
                    | 'tls'
                    | 'ssh'
                    | 'dnssec'
                    | 'dot'
                    | 'doh'
                    | 'ftps'
                    | 'ftps-implicit'
                    | 'smtp'
                    | 'smtps' =
                    val === 'ssh' ||
                    val === 'dnssec' ||
                    val === 'dot' ||
                    val === 'doh' ||
                    val === 'ftps' ||
                    val === 'ftps-implicit' ||
                    val === 'smtp' ||
                    val === 'smtps'
                      ? val
                      : 'tls';
                  setScanProtocol(next);
                  if (
                    port === '443' ||
                    port === '22' ||
                    port === '53' ||
                    port === '853' ||
                    port === '21' ||
                    port === '990' ||
                    port === '587' ||
                    port === '465' ||
                    port === '25'
                  ) {
                    setPort(
                      next === 'ssh'
                        ? '22'
                        : next === 'dnssec'
                          ? '53'
                          : next === 'dot'
                            ? '853'
                            : next === 'ftps'
                              ? '21'
                              : next === 'ftps-implicit'
                                ? '990'
                                : next === 'smtp'
                                  ? '587'
                                  : next === 'smtps'
                                    ? '465'
                                    : '443'
                    );
                  }
                }}
                disabled={loading}
              >
                <option value="tls">TLS / HTTPS (:443)</option>
                <option value="dot">DoT (:853)</option>
                <option value="doh">DoH (:443)</option>
                <option value="dnssec">DNSSEC (:53)</option>
                <option value="ftps">FTPS Explicit (:21)</option>
                <option value="ftps-implicit">FTPS Implicit (:990)</option>
                <option value="smtp">SMTP STARTTLS (:587)</option>
                <option value="smtps">SMTPS Implicit (:465)</option>
                <option value="ssh">SSH-2 (:22)</option>
              </select>
            </div>

            <div style={{ flex: '1', minWidth: '240px' }} className="form-group">
              <label className="form-label">
                {scanProtocol === 'dnssec'
                  ? 'TARGET_DOMAIN'
                  : scanProtocol === 'dot' || scanProtocol === 'doh'
                    ? 'DNS_RESOLVER_HOST / IP'
                    : 'TARGET_HOSTNAME / IP'}
              </label>
              <input 
                type="text" 
                className="input-field input-field-mono" 
                placeholder={
                  scanProtocol === 'ssh'
                    ? 'e.g. github.com or bastion.corp.local'
                    : scanProtocol === 'dnssec'
                      ? 'e.g. cloudflare.com or corp.internal'
                      : scanProtocol === 'dot'
                        ? 'e.g. 1.1.1.1 or dns.quad9.net'
                        : scanProtocol === 'doh'
                          ? 'e.g. cloudflare-dns.com or dns.google'
                          : scanProtocol === 'ftps' || scanProtocol === 'ftps-implicit'
                            ? 'e.g. test.rebex.net or ftp.corp.local'
                            : scanProtocol === 'smtp' || scanProtocol === 'smtps'
                              ? 'e.g. smtp.gmail.com or mail.corp.local'
                              : 'e.g. cloudflare.com or internal-server'
                }
                value={host}
                onChange={(e) => setHost(e.target.value)}
                disabled={loading}
              />
            </div>

            {scanProtocol === 'dnssec' && (
              <div style={{ width: '210px' }} className="form-group">
                <label className="form-label">DNS_RESOLVER (OPT)</label>
                <input
                  type="text"
                  className="input-field input-field-mono"
                  placeholder="System default / DoH"
                  value={dnsResolver}
                  onChange={(e) => setDnsResolver(e.target.value)}
                  disabled={loading}
                />
              </div>
            )}

            <div style={{ width: '120px' }} className="form-group">
              <label className="form-label">NETWORK_PORT</label>
              <input 
                type="number" 
                className="input-field input-field-mono" 
                placeholder={
                  scanProtocol === 'ssh'
                    ? '22'
                    : scanProtocol === 'dnssec'
                      ? '53'
                      : scanProtocol === 'dot'
                        ? '853'
                        : scanProtocol === 'ftps'
                          ? '21'
                          : scanProtocol === 'ftps-implicit'
                            ? '990'
                            : scanProtocol === 'smtp'
                              ? '587'
                              : scanProtocol === 'smtps'
                                ? '465'
                                : '443'
                }
                value={port}
                onChange={(e) => setPort(e.target.value)}
                disabled={loading}
              />
            </div>

            <button 
              type="submit" 
              className={`btn btn-primary ${loading ? 'btn-disabled' : ''}`}
              style={{ height: '46px', marginBottom: '1.5rem' }}
              disabled={loading}
            >
              {loading ? (
                <>
                  <span className="cursor-blink">⠋</span> RUNNING_DEEP_HANDSHAKE_AUDIT...
                </>
              ) : (
                scanProtocol === 'ssh'
                  ? 'RUN SSH PQC AUDIT'
                  : scanProtocol === 'dnssec'
                    ? 'RUN DNSSEC AUDIT'
                    : scanProtocol === 'dot'
                      ? 'RUN DoT (:853) AUDIT'
                      : scanProtocol === 'doh'
                        ? 'RUN DoH (:443) AUDIT'
                        : scanProtocol === 'ftps'
                          ? 'RUN FTPS (:21) AUDIT'
                          : scanProtocol === 'ftps-implicit'
                            ? 'RUN FTPS (:990) AUDIT'
                            : scanProtocol === 'smtp'
                              ? 'RUN SMTP STARTTLS AUDIT'
                              : scanProtocol === 'smtps'
                                ? 'RUN SMTPS (:465) AUDIT'
                                : 'RUN TLS PQC AUDIT'
              )}
            </button>
          </form>
        ) : (
          <form onSubmit={handleBatchScan} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
              <label className="form-label" style={{ marginBottom: 0 }}>
                MULTI-SITE LIST OR CSV CONTENT (UP TO 50 TARGETS)
              </label>
              <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
                <label
                  className="btn btn-secondary"
                  style={{ padding: '0.4rem 0.85rem', fontSize: '0.78rem', fontFamily: 'var(--font-mono)', cursor: 'pointer' }}
                >
                  UPLOAD CSV FILE
                  <input
                    type="file"
                    accept=".csv,.txt,text/csv"
                    onChange={handleCsvFileUpload}
                    style={{ display: 'none' }}
                    disabled={loading}
                  />
                </label>
                <button
                  type="button"
                  onClick={handleDownloadSampleCsv}
                  className="btn btn-secondary"
                  style={{ padding: '0.4rem 0.85rem', fontSize: '0.78rem', fontFamily: 'var(--font-mono)' }}
                >
                  SAMPLE CSV
                </button>
              </div>
            </div>

            {csvFileName && (
              <div style={{ fontSize: '0.78rem', color: 'var(--cyan-accent)', fontFamily: 'var(--font-mono)' }}>
                Loaded file: {csvFileName}
              </div>
            )}

            <textarea
              className="input-field input-field-mono"
              rows={5}
              placeholder={"Paste 3-4+ URLs/hosts (comma or newline separated) or CSV rows:\ncloudflare.com,443\ngoogle.com,443\ninternal-app.corp.local,8443"}
              value={batchText}
              onChange={(e) => {
                setBatchText(e.target.value);
                if (csvFileName) setCsvFileName(null);
              }}
              disabled={loading}
              style={{ resize: 'vertical', lineHeight: '1.5' }}
            />

            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button
                type="submit"
                className={`btn btn-primary ${loading ? 'btn-disabled' : ''}`}
                disabled={loading}
              >
                {loading ? (
                  <>
                    <span className="cursor-blink">⠋</span> SCANNING_BATCH_TARGETS...
                  </>
                ) : (
                  'RUN BATCH PQC & CNSA AUDIT'
                )}
              </button>
            </div>
          </form>
        )}

        {error && (
          <div style={{ marginTop: '1rem', padding: '1rem', borderRadius: '8px', border: '1px solid rgba(239, 68, 68, 0.4)', background: 'var(--error-red-glow)', color: '#ff8888', fontSize: '0.9rem', fontFamily: 'var(--font-mono)' }}>
            <strong>[AUDIT_FAILED]:</strong> {error}
          </div>
        )}
      </section>

      {/* BATCH RESULTS INVENTORY PANEL */}
      {batchResults.length > 0 && batchSummary && (
        <section className="cyber-card glow-violet">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem', borderBottom: '1px solid var(--border-color)', paddingBottom: '1rem', marginBottom: '1.25rem' }}>
            <div>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>CRYPTOGRAPHIC_INVENTORY_REPORT</span>
              <h2 style={{ fontSize: '1.3rem', fontFamily: 'var(--font-mono)' }}>
                BATCH_AUDIT_RESULTS ({batchSummary.total} TARGETS)
              </h2>
            </div>

            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              <button
                type="button"
                onClick={() => handleExport('csv', batchResults)}
                className="btn btn-primary"
                style={{ padding: '0.45rem 0.9rem', fontSize: '0.78rem', fontFamily: 'var(--font-mono)' }}
              >
                EXPORT CSV
              </button>
              <button
                type="button"
                onClick={() => handleExport('json', batchResults)}
                className="btn btn-secondary"
                style={{ padding: '0.45rem 0.9rem', fontSize: '0.78rem', fontFamily: 'var(--font-mono)' }}
              >
                EXPORT JSON
              </button>
            </div>
          </div>

          {/* Summary KPI Strip */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(135px, 1fr))', gap: '0.75rem', marginBottom: '1.25rem', fontFamily: 'var(--font-mono)' }}>
            <div style={{ background: 'rgba(0,0,0,0.2)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.75rem' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>SCANNED</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 'bold' }}>{batchSummary.succeeded}/{batchSummary.total}</div>
            </div>
            <div style={{ background: 'rgba(0,0,0,0.2)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.75rem' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>PQC / HYBRID</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 'bold', color: 'var(--violet-accent)' }}>{batchSummary.quantumReady + batchSummary.hybrid}</div>
            </div>
            <div style={{ background: 'rgba(0,0,0,0.2)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.75rem' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>CNSA 2.0</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 'bold', color: 'var(--success-green)' }}>{batchSummary.cnsa2}</div>
            </div>
            <div style={{ background: 'rgba(0,0,0,0.2)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.75rem' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>CNSA 1.0</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 'bold', color: 'var(--cyan-accent)' }}>{batchSummary.cnsa1}</div>
            </div>
            <div style={{ background: 'rgba(0,0,0,0.2)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.75rem' }}>
              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>NON-CNSA</div>
              <div style={{ fontSize: '1.25rem', fontWeight: 'bold', color: 'var(--error-red)' }}>{batchSummary.cnsaNonCompliant}</div>
            </div>
          </div>

          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem', fontFamily: 'var(--font-mono)' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid var(--border-color)', color: 'var(--text-muted)', textAlign: 'left' }}>
                  <th style={{ padding: '0.6rem 0.5rem' }}>Target</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>TLS</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>Key Exchange</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>PQC</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>CNSA</th>
                  <th style={{ padding: '0.6rem 0.5rem' }}>Disallowed</th>
                </tr>
              </thead>
              <tbody>
                {batchResults.map((item, idx) => {
                  const isSelected = result?.host === item.host && result?.port === item.port;
                  const cnsaBadge = getCnsaBadge(item.cnsa?.overallLevel);
                  return (
                    <tr
                      key={`${item.host}:${item.port}:${idx}`}
                      onClick={() => item.success && setResult(item)}
                      style={{
                        borderBottom: '1px solid rgba(255,255,255,0.05)',
                        cursor: item.success ? 'pointer' : 'default',
                        background: isSelected ? 'rgba(0, 240, 255, 0.08)' : 'transparent'
                      }}
                    >
                      <td style={{ padding: '0.65rem 0.5rem', color: 'var(--cyan-accent)', fontWeight: isSelected ? 'bold' : 'normal' }}>
                        {item.host}:{item.port}
                      </td>
                      <td style={{ padding: '0.65rem 0.5rem' }}>
                        {item.success ? item.tlsVersion || '—' : <span style={{ color: 'var(--error-red)' }}>FAILED</span>}
                      </td>
                      <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-secondary)' }}>
                        {item.success ? item.keyExchangeGroup || 'Classic' : item.error || 'Error'}
                      </td>
                      <td style={{ padding: '0.65rem 0.5rem' }}>
                        {item.success ? (
                          <span
                            className={`badge ${
                              item.isEncrypted === false
                                ? 'badge-error'
                                : item.isQuantumReady
                                  ? 'badge-success'
                                  : item.isHybrid
                                    ? 'badge-violet'
                                    : 'badge-warning'
                            }`}
                            style={{ fontSize: '0.65rem', padding: '0.18rem 0.5rem' }}
                          >
                            {item.isEncrypted === false
                              ? 'NO ENCRYPTION'
                              : item.isQuantumReady
                                ? 'PQC READY'
                                : item.isHybrid
                                  ? 'HYBRID'
                                  : 'CLASSIC'}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td style={{ padding: '0.65rem 0.5rem' }}>
                        {item.success ? (
                          <span className={`badge ${cnsaBadge.className}`} style={{ fontSize: '0.65rem', padding: '0.18rem 0.5rem' }}>
                            {cnsaBadge.label}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-muted)', maxWidth: '240px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {item.cnsa?.disallowedAlgorithms?.length ? item.cnsa.disallowedAlgorithms.join(', ') : 'None'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '0.75rem', fontFamily: 'var(--font-mono)' }}>
            Tip: Click any completed row to inspect its full TLS, protocol/group enumeration, and CNSA breakdown below.
          </p>
        </section>
      )}

      {/* RESULTS DISPLAY PANEL */}
      {result && (
        <section
          className="cyber-card"
          style={{
            overflow: 'visible',
            borderLeftWidth: '4px',
            borderLeftColor:
              result.isEncrypted === false
                ? 'var(--error-red)'
                : result.isQuantumReady
                  ? 'var(--success-green)'
                  : result.isHybrid
                    ? 'var(--violet-accent)'
                    : 'var(--warning-amber)'
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '1rem', marginBottom: '2rem', borderBottom: '1px solid var(--border-color)', paddingBottom: '1rem' }}>
            <div>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>AUDIT_REPORT_FOR:</span>
              <h2 style={{ fontSize: '1.5rem', fontFamily: 'var(--font-mono)' }}>
                {result.host}:{result.port}
              </h2>
              <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.6rem' }}>
                <button
                  type="button"
                  onClick={() => handleExport('csv', [result])}
                  className="btn btn-secondary"
                  style={{ padding: '0.3rem 0.65rem', fontSize: '0.72rem', fontFamily: 'var(--font-mono)' }}
                >
                  EXPORT CSV
                </button>
                <button
                  type="button"
                  onClick={() => handleExport('json', [result])}
                  className="btn btn-secondary"
                  style={{ padding: '0.3rem 0.65rem', fontSize: '0.72rem', fontFamily: 'var(--font-mono)' }}
                >
                  EXPORT JSON
                </button>
              </div>
            </div>
            
            {/* Status Rating Banner */}
            <div style={{ display: 'flex', gap: '1.25rem', flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.25rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                  <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>PQC_READINESS</span>
                  <span className="info-tooltip">
                    <button
                      type="button"
                      className="info-tooltip-trigger"
                      aria-label="Explain PQC Readiness and CNSA 1.0/2.0 relationship"
                    >
                      ?
                    </button>
                    <div className="info-tooltip-content" role="tooltip">
                      <div style={{ color: '#fff', fontWeight: 600, marginBottom: '0.4rem', fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                        PQC Readiness vs. CNSA 1.0 &amp; 2.0
                      </div>
                      <ul style={{ paddingLeft: '1.1rem', margin: '0 0 0.5rem 0', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                        <li>
                          <strong>QUANTUM READY:</strong> Both key establishment and authentication/certificates use post-quantum algorithms (aligns with <strong>CNSA 2.0</strong> when using ML-KEM-1024 + ML-DSA-87 / LMS / XMSS).
                        </li>
                        <li>
                          <strong>PQC HYBRID:</strong> Uses PQC hybrid key exchange (e.g., X25519MLKEM768) to defend against <em>collect-today, decrypt-later</em>, while certificates/host keys remain classical. Commercial hybrids below ML-KEM-1024 do not meet strict <strong>CNSA 2.0</strong>.
                        </li>
                        <li>
                          <strong>CLASSIC ONLY:</strong> Uses only classical ECC/RSA/DH. Even <strong>CNSA 1.0</strong> (P-384 / RSA &ge; 3072) is classical—it protects against current threats, not scaled quantum computers or retroactive decryption.
                        </li>
                        <li>
                          <strong>NO ENCRYPTION:</strong> The endpoint accepted a plaintext TCP connection without TLS encryption (e.g., HTTP or cleartext FTP/SMTP). All traffic is exposed in cleartext.
                        </li>
                      </ul>
                      <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.45rem', color: 'var(--text-muted)', fontSize: '0.72rem' }}>
                        Note: For <strong>DNSSEC</strong>, IETF PQC signature standards are not yet finalized, so <strong>CNSA 1.0 + CLASSIC ONLY</strong> is currently the highest achievable posture.
                      </div>
                    </div>
                  </span>
                </div>
                {result.isEncrypted === false ? (
                  <span className="badge badge-error" style={{ fontSize: '0.9rem', padding: '0.45rem 0.9rem' }}>NO ENCRYPTION</span>
                ) : result.isQuantumReady ? (
                  <span className="badge badge-success" style={{ fontSize: '0.9rem', padding: '0.45rem 0.9rem' }}>QUANTUM READY</span>
                ) : result.isHybrid ? (
                  <span className="badge badge-violet" style={{ fontSize: '0.9rem', padding: '0.45rem 0.9rem' }}>PQC HYBRID</span>
                ) : (
                  <span className="badge badge-warning" style={{ fontSize: '0.9rem', padding: '0.45rem 0.9rem' }}>CLASSIC ONLY</span>
                )}
              </div>

              {result.cnsa && (
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: '0.25rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                      Overall CNSA status
                    </span>
                    <span className="info-tooltip">
                      <button
                        type="button"
                        className="info-tooltip-trigger"
                        aria-label="Explain Overall CNSA status"
                      >
                        ?
                      </button>
                      <div className="info-tooltip-content" role="tooltip">
                        <div style={{ color: '#fff', fontWeight: 600, marginBottom: '0.4rem', fontFamily: 'var(--font-mono)', fontSize: '0.74rem' }}>
                          How Overall CNSA Status Is Calculated
                        </div>
                        <p style={{ marginBottom: '0.5rem' }}>
                          Uses a strict <strong>weakest-link</strong> rule: if <em>any</em> enabled protocol, key exchange group, cipher, or certificate in the chain is not CNSA-approved, overall status is marked <strong>NON-CNSA</strong>.
                        </p>
                        <ul style={{ paddingLeft: '1.1rem', margin: '0 0 0.5rem 0', display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
                          <li>
                            <strong>Certificates &amp; Signatures:</strong> CNSA 1.0 requires P-384/P-521 or RSA &ge; 3072 with SHA-384/512; CNSA 2.0 requires ML-DSA-87, LMS, or XMSS (P-256, SHA-256, DSA, and EdDSA fail).
                          </li>
                          <li>
                            <strong>Key Exchange:</strong> CNSA 1.0 requires P-384/P-521 or DH &ge; 3072; CNSA 2.0 mandates ML-KEM-1024 (X25519, P-256, and hybrid X25519MLKEM768 fail strict CNSA).
                          </li>
                        </ul>
                        {result.cnsa.disallowedAlgorithms.length > 0 && (
                          <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.45rem', color: '#fca5a5', fontFamily: 'var(--font-mono)', fontSize: '0.7rem' }}>
                            <strong>Flagged on this host:</strong> {result.cnsa.disallowedAlgorithms.join(', ')}
                          </div>
                        )}
                      </div>
                    </span>
                  </div>
                  <span
                    className={`badge ${getCnsaBadge(result.cnsa.overallLevel).className}`}
                    style={{ fontSize: '0.9rem', padding: '0.45rem 0.9rem' }}
                  >
                    {getCnsaBadge(result.cnsa.overallLevel).label}
                  </span>
                </div>
              )}
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '2rem' }}>
            
            {/* Handshake Technical Grid */}
            <div>
              <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '1rem' }}>[1] TLS_HANDSHAKE_TELEMETRY</h3>
              
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.9rem', fontFamily: 'var(--font-mono)' }}>
                <tbody>
                  <tr style={{ borderBottom: '1px solid var(--border-color)' }}>
                    <td style={{ padding: '0.75rem 0', color: 'var(--text-secondary)' }}>TLS version</td>
                    <td style={{ padding: '0.75rem 0', textAlign: 'right', fontWeight: 'bold' }}>{result.tlsVersion || 'Unknown'}</td>
                  </tr>
                  <tr style={{ borderBottom: '1px solid var(--border-color)' }}>
                    <td style={{ padding: '0.75rem 0', color: 'var(--text-secondary)' }}>Cipher suite</td>
                    <td style={{ padding: '0.75rem 0', textAlign: 'right', color: 'var(--cyan-accent)' }}>{result.cipher || 'Unknown'}</td>
                  </tr>
                  <tr style={{ borderBottom: '1px solid var(--border-color)' }}>
                    <td style={{ padding: '0.75rem 0', color: 'var(--text-secondary)' }}>Key Exchange Group</td>
                    <td style={{ padding: '0.75rem 0', textAlign: 'right', color: result.isEncrypted === false ? 'var(--error-red)' : result.isPqcKeyExchange ? 'var(--violet-accent)' : 'var(--warning-amber)' }}>
                      {result.keyExchangeGroup || (result.isEncrypted === false ? 'None' : 'Classic (ECDH/DH)')}
                    </td>
                  </tr>
                  <tr style={{ borderBottom: '1px solid var(--border-color)' }}>
                    <td style={{ padding: '0.75rem 0', color: 'var(--text-secondary)' }}>Key Exchange Category</td>
                    <td style={{ padding: '0.75rem 0', textAlign: 'right' }}>
                      {result.isEncrypted === false ? (
                        <span style={{ color: 'var(--error-red)' }}>Unencrypted (Plaintext)</span>
                      ) : result.isPqcKeyExchange ? (
                        <span style={{ color: 'var(--success-green)' }}>Post-Quantum Hybrid</span>
                      ) : (
                        <span style={{ color: 'var(--warning-amber)' }}>Classic Cryptography</span>
                      )}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* Recommendations / Next Actions */}
            <div>
              <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '1rem' }}>[2] REMEDIATION_ADVISORY</h3>
              
              <div style={{ background: 'rgba(255,255,255,0.02)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '1rem', fontSize: '0.875rem', lineHeight: '1.5' }}>
                {result.isEncrypted === false ? (
                  <div>
                    <p style={{ color: 'var(--error-red)', marginBottom: '0.5rem' }}>
                      <strong>Audit Result: No Encryption (Plaintext).</strong> This endpoint accepted a connection without negotiating TLS encryption. All traffic, headers, and credentials are transmitted in cleartext.
                    </p>
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
                      <strong>Next step:</strong> Terminate TLS 1.3 in front of this service (e.g., via NGINX or a TLS-enabled server) with PQC hybrid key exchange (<b>SecP384r1MLKEM1024</b> / <b>ML-KEM-1024</b>) and disable plaintext access.
                    </p>
                  </div>
                ) : result.isQuantumReady ? (
                  <p style={{ color: 'var(--success-green)' }}>
                    <strong>Audit Result: Excellent.</strong> The target endpoint is fully prepared for the quantum computing era. It negotiates quantum-safe hybrid key exchanges and utilizes next-generation PQC certificate algorithms. No actions are required at this time.
                  </p>
                ) : result.isHybrid ? (
                  <div>
                    <p style={{ color: 'var(--text-primary)', marginBottom: '0.5rem' }}>
                      <strong>Audit Result: Hybrid Secure.</strong> The connection negotiates quantum-safe key exchange, protecting session traffic from being decrypted by future quantum computers (Store Now, Decrypt Later).
                    </p>
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
                      <strong>Next step:</strong> Upgrade the SSL/TLS certificate to a PQC algorithm (like <b>ML-DSA</b>) when CA authorities offer general support to make authentication quantum-safe.
                    </p>
                  </div>
                ) : (
                  <div>
                    <p style={{ color: 'var(--warning-amber)', marginBottom: '0.5rem' }}>
                      <strong>Audit Result: Classic Only.</strong> The server is vulnerable to "Store Now, Decrypt Later" strategy. A quantum computer can decrypt records of all negotiated TLS keys in the future.
                    </p>
                    <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem' }}>
                      <strong>Next step:</strong> Upgrade reverse proxy (e.g. NGINX, HAProxy, Cloudflare edge) to enable hybrid PQC key exchange groups (like <b>X25519MLKEM768</b>). Ensure TLS 1.3 is forced.
                    </p>
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* DNSSEC Chain & Key Audit Panel */}
          {result.dnssec && (
            <div style={{ marginTop: '2rem' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.75rem' }}>
                <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                  [3] DNSSEC_CHAIN_&amp;_KEY_AUDIT
                </h3>
                <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', fontFamily: 'var(--font-mono)' }}>
                  <span className={`badge ${result.dnssec.signed ? 'badge-success' : 'badge-error'}`} style={{ fontSize: '0.68rem' }}>
                    {result.dnssec.signed ? 'SIGNED ZONE' : 'UNSIGNED'}
                  </span>
                  <span className="badge badge-cyan" style={{ fontSize: '0.68rem' }}>
                    {result.dnssec.transport.toUpperCase()} &bull; {result.dnssec.resolverUsed}
                  </span>
                  {result.dnssec.authenticatedData && (
                    <span className="badge badge-violet" style={{ fontSize: '0.68rem' }}>AD VALIDATED</span>
                  )}
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1rem', fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                {/* DNSKEY Records */}
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>
                    DNSKEY RECORDS ({result.dnssec.dnskeys.length})
                  </div>
                  {result.dnssec.dnskeys.length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', color: 'var(--text-secondary)' }}>
                      {result.dnssec.dnskeys.map((k, idx) => (
                        <div key={`${k.keyTag}-${idx}`} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)', paddingBottom: '0.35rem' }}>
                          <div style={{ color: 'var(--text-primary)' }}>
                            <strong>{k.role}</strong> #{k.keyTag} (flags {k.flags})
                          </div>
                          <div>
                            {k.algorithmName} (ID {k.algorithmId}){k.keyBits ? ` • ${k.keyBits}-bit` : ''}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div style={{ color: 'var(--text-muted)' }}>No DNSKEY records published.</div>
                  )}
                </div>

                {/* DS Records */}
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>
                    PARENT DS RECORDS ({result.dnssec.dsRecords.length})
                  </div>
                  {result.dnssec.dsRecords.length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', color: 'var(--text-secondary)' }}>
                      {result.dnssec.dsRecords.map((ds, idx) => (
                        <div key={`${ds.keyTag}-${ds.digestType}-${idx}`} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)', paddingBottom: '0.35rem' }}>
                          <div style={{ color: 'var(--text-primary)' }}>
                            KeyTag #{ds.keyTag} &bull; {ds.digestName} (Type {ds.digestType})
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', wordBreak: 'break-all' }}>
                            Alg: {ds.algorithmName} • {ds.digestHex.slice(0, 24)}...
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div style={{ color: 'var(--text-muted)' }}>No DS record found at parent zone.</div>
                  )}
                </div>

                {/* RRSIG Records */}
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>
                    RRSIG SIGNATURES ({result.dnssec.rrsigs.length})
                  </div>
                  {result.dnssec.rrsigs.length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem', color: 'var(--text-secondary)' }}>
                      {result.dnssec.rrsigs.map((sig, idx) => (
                        <div key={`${sig.typeCovered}-${sig.keyTag}-${idx}`} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)', paddingBottom: '0.35rem' }}>
                          <div style={{ color: sig.expired ? 'var(--error-red)' : 'var(--text-primary)' }}>
                            {sig.typeCovered} &bull; {sig.algorithmName} {sig.expired ? '(EXPIRED)' : ''}
                          </div>
                          <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                            Valid: {sig.inception.slice(0, 10)} to {sig.expiration.slice(0, 10)}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div style={{ color: 'var(--text-muted)' }}>No RRSIG signatures returned.</div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* SSH KEXINIT Algorithms Panel */}
          {result.ssh && (
            <div style={{ marginTop: '2rem' }}>
              <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '0.75rem' }}>
                [3] SSH_KEXINIT_ADVERTISED_ALGORITHMS
              </h3>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '1rem', fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>KEX ALGORITHMS ({result.ssh.kexAlgorithms.length})</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', color: 'var(--text-secondary)' }}>
                    {result.ssh.kexAlgorithms.map((a) => <div key={a}>{a}</div>)}
                  </div>
                </div>
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>HOST KEY ALGORITHMS ({result.ssh.hostKeyAlgorithms.length})</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', color: 'var(--text-secondary)' }}>
                    {result.ssh.hostKeyAlgorithms.map((a) => <div key={a}>{a}</div>)}
                  </div>
                </div>
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>CIPHERS ({result.ssh.ciphersServerToClient.length})</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', color: 'var(--text-secondary)' }}>
                    {result.ssh.ciphersServerToClient.map((a) => <div key={a}>{a}</div>)}
                  </div>
                </div>
                <div style={{ background: 'rgba(0,0,0,0.18)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '0.9rem' }}>
                  <div style={{ color: 'var(--cyan-accent)', marginBottom: '0.5rem', fontWeight: 'bold' }}>MACS ({result.ssh.macsServerToClient.length})</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', color: 'var(--text-secondary)' }}>
                    {result.ssh.macsServerToClient.map((a) => <div key={a}>{a}</div>)}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Enumerated Protocols & Key Exchange Groups */}
          {(result.protocolSupport || result.groupSupport) && (
            <div style={{ marginTop: '2rem', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '2rem' }}>
              {result.protocolSupport && (
                <div>
                  <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '0.75rem' }}>
                    [3A] TLS_VERSION_ENUMERATION
                  </h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    {result.protocolSupport.map((proto) => {
                      const isSupported = proto.status === 'supported';
                      const isLegacySupported = isSupported && proto.cnsaLevel === 'NON_COMPLIANT';
                      const cnsaBadge = getCnsaBadge(proto.cnsaLevel);
                      return (
                        <div
                          key={proto.version}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '0.75rem',
                            padding: '0.65rem 0.85rem',
                            borderRadius: '8px',
                            background: isLegacySupported ? 'var(--error-red-glow)' : 'rgba(0,0,0,0.18)',
                            border: `1px solid ${isLegacySupported ? 'rgba(239, 68, 68, 0.4)' : 'var(--border-color)'}`,
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.82rem'
                          }}
                        >
                          <div>
                            <div style={{ fontWeight: 'bold', color: 'var(--text-primary)' }}>{proto.version}</div>
                            {proto.cipher && (
                              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)' }}>{proto.cipher}</div>
                            )}
                          </div>
                          <div style={{ display: 'flex', gap: '0.4rem', alignItems: 'center', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                            {isSupported && (
                              <span className={`badge ${cnsaBadge.className}`} style={{ fontSize: '0.66rem', padding: '0.18rem 0.5rem' }}>
                                {cnsaBadge.label}
                              </span>
                            )}
                            <span
                              className={`badge ${
                                isLegacySupported
                                  ? 'badge-error'
                                  : isSupported
                                    ? 'badge-success'
                                    : 'badge-violet'
                              }`}
                              style={{
                                fontSize: '0.66rem',
                                padding: '0.18rem 0.5rem',
                                opacity: isSupported ? 1 : 0.6
                              }}
                            >
                              {proto.status === 'supported'
                                ? 'ENABLED'
                                : proto.status === 'rejected'
                                  ? 'DISABLED'
                                  : 'CLIENT N/A'}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {result.groupSupport && (
                <div>
                  <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '0.75rem' }}>
                    [3B] KEY_EXCHANGE_GROUPS_ENUMERATION
                  </h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                    {result.groupSupport.map((grp) => {
                      const isSupported = grp.status === 'supported';
                      const isDisallowedSupported = isSupported && grp.cnsaLevel === 'NON_COMPLIANT';
                      const cnsaBadge = getCnsaBadge(grp.cnsaLevel);
                      return (
                        <div
                          key={grp.group}
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: '0.5rem',
                            padding: '0.5rem 0.75rem',
                            borderRadius: '8px',
                            background: isDisallowedSupported ? 'var(--error-red-glow)' : 'rgba(0,0,0,0.18)',
                            border: `1px solid ${isDisallowedSupported ? 'rgba(239, 68, 68, 0.35)' : 'var(--border-color)'}`,
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.8rem'
                          }}
                        >
                          <span style={{ color: isSupported ? 'var(--text-primary)' : 'var(--text-muted)' }}>
                            {grp.group}
                          </span>
                          <div style={{ display: 'flex', gap: '0.35rem', alignItems: 'center' }}>
                            {isSupported && (
                              <span className={`badge ${cnsaBadge.className}`} style={{ fontSize: '0.64rem', padding: '0.15rem 0.45rem' }}>
                                {cnsaBadge.label}
                              </span>
                            )}
                            <span
                              className={`badge ${
                                isDisallowedSupported
                                  ? 'badge-error'
                                  : isSupported
                                    ? 'badge-success'
                                    : 'badge-violet'
                              }`}
                              style={{
                                fontSize: '0.64rem',
                                padding: '0.15rem 0.45rem',
                                opacity: isSupported ? 1 : 0.55
                              }}
                            >
                              {grp.status === 'supported'
                                ? 'SUPPORTED'
                                : grp.status === 'rejected'
                                  ? 'REJECTED'
                                  : 'CLIENT N/A'}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* CNSA 1.0 / 2.0 Compliance Panel */}
          {result.cnsa && (
            <div style={{ marginTop: '2rem' }}>
              <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '0.75rem' }}>
                [4] NSA_CNSA_1.0_/_2.0_POLICY_AUDIT
              </h3>
              <div
                style={{
                  background: result.cnsa.overallLevel === 'NON_COMPLIANT' ? 'var(--error-red-glow)' : 'rgba(255,255,255,0.02)',
                  border: `1px solid ${result.cnsa.overallLevel === 'NON_COMPLIANT' ? 'rgba(239, 68, 68, 0.35)' : 'var(--border-color)'}`,
                  borderRadius: '8px',
                  padding: '1rem',
                  marginBottom: '1rem',
                  fontSize: '0.875rem',
                  color: result.cnsa.overallLevel === 'NON_COMPLIANT' ? '#fca5a5' : 'var(--text-primary)'
                }}
              >
                {result.cnsa.summary}
              </div>

              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem', fontFamily: 'var(--font-mono)' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid var(--border-color)', color: 'var(--text-muted)', textAlign: 'left' }}>
                      <th style={{ padding: '0.6rem 0.5rem' }}>Component</th>
                      <th style={{ padding: '0.6rem 0.5rem' }}>Algorithm</th>
                      <th style={{ padding: '0.6rem 0.5rem' }}>CNSA Status</th>
                      <th style={{ padding: '0.6rem 0.5rem' }}>Assessment</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.cnsa.findings.map((finding, idx) => {
                      const badge = getCnsaBadge(finding.level);
                      return (
                        <tr key={idx} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                          <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                            {formatCategoryLabel(finding.category)}
                            {finding.target && (
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{finding.target}</div>
                            )}
                          </td>
                          <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-primary)' }}>
                            {finding.algorithm}
                          </td>
                          <td style={{ padding: '0.65rem 0.5rem', whiteSpace: 'nowrap' }}>
                            <span className={`badge ${badge.className}`} style={{ fontSize: '0.68rem', padding: '0.2rem 0.55rem' }}>
                              {badge.label}
                            </span>
                          </td>
                          <td style={{ padding: '0.65rem 0.5rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-sans)', fontSize: '0.82rem' }}>
                            {finding.reason}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Certificate Detail List */}
          <div style={{ marginTop: '2rem' }}>
            <h3 style={{ fontSize: '1rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)', marginBottom: '1rem' }}>[5] CERTIFICATE_CHAIN_AUDIT</h3>
            
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              {result.certificates && result.certificates.length > 0 ? (
                result.certificates.map((cert, idx) => (
                  <div 
                    key={idx} 
                    style={{ background: 'rgba(0,0,0,0.15)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '1rem' }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '0.5rem' }}>
                      <div style={{ fontWeight: 'bold', fontSize: '0.9rem', fontFamily: 'var(--font-mono)' }}>
                        <span style={{ color: 'var(--cyan-accent)' }}>[{idx}]</span> {cert.subject.match(/CN\s*=\s*([^,]+)/)?.[1] || cert.subject}
                      </div>
                      <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                        <span className={`badge ${cert.isPqc ? 'badge-success' : 'badge-warning'}`} style={{ fontSize: '0.7rem' }}>
                          {cert.isPqc ? 'Quantum Safe Cert' : 'Classic Cert'}
                        </span>
                        {cert.cnsaKeyLevel && (
                          <span className={`badge ${getCnsaBadge(cert.cnsaKeyLevel).className}`} style={{ fontSize: '0.7rem' }}>
                            Key: {getCnsaBadge(cert.cnsaKeyLevel).label}
                          </span>
                        )}
                        {cert.cnsaSignatureLevel && (
                          <span className={`badge ${getCnsaBadge(cert.cnsaSignatureLevel).className}`} style={{ fontSize: '0.7rem' }}>
                            Sig: {getCnsaBadge(cert.cnsaSignatureLevel).label}
                          </span>
                        )}
                      </div>
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '0.75rem', fontSize: '0.8rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
                      <div><strong>Issuer:</strong> {cert.issuer.match(/CN\s*=\s*([^,]+)/)?.[1] || cert.issuer}</div>
                      <div><strong>Public Key Alg:</strong> {cert.publicKeyAlgorithm}</div>
                      <div><strong>Signature Alg:</strong> {cert.signatureAlgorithm}</div>
                      <div><strong>Validity Period:</strong> {cert.validFrom} to {cert.validTo}</div>
                    </div>
                  </div>
                ))
              ) : (
                <div style={{ color: 'var(--text-secondary)', fontSize: '0.9rem', textAlign: 'center', padding: '1.5rem', border: '1px dashed var(--border-color)', borderRadius: '8px' }}>
                  No certificate details could be parsed for this connection.
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* FUTURE SPRINTS / ROADMAP COMPONENT */}
      <section className="cyber-card" style={{ opacity: '0.85', borderStyle: 'dashed' }}>
        <div style={{ borderBottom: '1px solid var(--border-color)', paddingBottom: '0.75rem', marginBottom: '1.25rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h2 style={{ fontSize: '1.1rem', fontFamily: 'var(--font-mono)', display: 'flex', alignItems: 'center', gap: '0.5rem', color: 'var(--text-secondary)' }}>
            <span style={{ color: 'var(--violet-accent)' }}>▲</span> FUTURE_SPRINT_PREVIEW
          </h2>
          <span className="badge badge-violet" style={{ fontSize: '0.65rem' }}>Roadmap</span>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.5rem' }}>
          
          {/* Live Multi-Site / CSV */}
          <div style={{ background: 'rgba(16, 185, 129, 0.04)', border: '1px solid rgba(16, 185, 129, 0.25)', borderRadius: '8px', padding: '1rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
              <h3 style={{ fontSize: '0.9rem', fontFamily: 'var(--font-mono)', color: 'var(--text-primary)' }}>CSV_BATCH_SCANNING</h3>
              <span className="badge badge-success" style={{ fontSize: '0.6rem', padding: '0.15rem 0.45rem' }}>LIVE</span>
            </div>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
              Multi-site scanning, CSV uploads, and JSON/CSV cryptographic inventory exports are now enabled.
            </p>
            <button
              type="button"
              onClick={() => { setScanMode('batch'); window.scrollTo({ top: 0, behavior: 'smooth' }); }}
              className="btn btn-secondary"
              style={{ width: '100%', padding: '0.45rem', fontSize: '0.75rem', fontFamily: 'var(--font-mono)' }}
            >
              OPEN BATCH SCANNER
            </button>
          </div>

          {/* Scheduled Scanning */}
          <div style={{ background: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.05)', borderRadius: '8px', padding: '1rem' }}>
            <h3 style={{ fontSize: '0.9rem', fontFamily: 'var(--font-mono)', marginBottom: '0.75rem', color: 'var(--text-secondary)' }}>AUTOMATED_SCHEDULER</h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '1rem' }}>
              Schedule automated batch audits to identify encryption regressions on critical interfaces.
            </p>
            <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
              {['Hourly', 'Daily', 'Weekly'].map((label) => (
                <button key={label} className="btn btn-secondary" style={{ padding: '0.35rem 0.75rem', fontSize: '0.75rem', cursor: 'not-allowed', color: 'var(--text-muted)' }} disabled>
                  {label}
                </button>
              ))}
            </div>
          </div>

          {/* Advanced Protocols */}
          <div style={{ background: 'rgba(255,255,255,0.01)', border: '1px solid rgba(255,255,255,0.05)', borderRadius: '8px', padding: '1rem' }}>
            <h3 style={{ fontSize: '0.9rem', fontFamily: 'var(--font-mono)', marginBottom: '0.75rem', color: 'var(--text-secondary)' }}>EXTENDED_PROTOCOLS</h3>
            <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: '0.5rem' }}>
              Planned support for auditing additional network protocols for PQC readiness:
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.25rem', fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
              <div style={{ color: 'var(--success-green)' }}>[x] SSH-2 (LIVE)</div>
              <div style={{ color: 'var(--success-green)' }}>[x] DNSSEC / DoT / DoH</div>
              <div style={{ color: 'var(--success-green)' }}>[x] FTPS (:21 / :990)</div>
              <div style={{ color: 'var(--success-green)' }}>[x] SMTP / SMTPS</div>
              <div>[ ] IPSec / RDP</div>
            </div>
          </div>

        </div>
      </section>

    </div>
  );
}
