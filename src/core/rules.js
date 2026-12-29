import { toPosixPath } from './utils.js';

export const SC081V3_PROFILES = Object.freeze({
  '2026': Object.freeze({
    id: '2026',
    label: '200d (Mar 2026)',
    maxDays: 200,
    maxHours: 4800,
    effectiveDate: '2026-03-15',
  }),
  '2027': Object.freeze({
    id: '2027',
    label: '100d (15 Mar 2027)',
    maxDays: 100,
    maxHours: 2400,
    effectiveDate: '2027-03-15',
  }),
  '2029': Object.freeze({
    id: '2029',
    label: '47d (15 Mar 2029)',
    maxDays: 47,
    maxHours: 1128,
    effectiveDate: '2029-03-15',
  }),
});

export const SC081V3_ORDER = Object.freeze(['2026', '2027', '2029']);

export const RULE_CATALOG = Object.freeze([
  {
    id: 'TLS-001',
    category: 'certificate',
    title: 'Expired X.509 Certificate',
    defaultSeverity: 'critical',
    description: 'X.509 certificate validTo timestamp is in the past and causes immediate TLS outages.',
    remediation: 'Renew and deploy a valid certificate immediately; enable automated ACME/cert-manager or Key Vault rotation.',
  },
  {
    id: 'TLS-002',
    category: 'certificate',
    title: 'X.509 Certificate Expiring Soon',
    defaultSeverity: 'medium',
    description: 'X.509 certificate expires within the configured warning window (default 30 days).',
    remediation: 'Rotate the certificate before expiration and verify automated renewal triggers are active.',
  },
  {
    id: 'TLS-003',
    category: 'sc081v3',
    title: 'CA/B Forum SC-081v3 Validity Exceeded',
    defaultSeverity: 'high',
    description: 'Certificate lifetime exceeds CA/B Forum Ballot SC-081v3 limit (200d Mar 2026, 100d Mar 2027, 47d Mar 2029).',
    remediation: 'Shorten certificate validity to match the active SC-081v3 phase and automate issuance/renewal.',
  },
  {
    id: 'TLS-004',
    category: 'certificate',
    title: 'Weak Cryptographic Signature or Key',
    defaultSeverity: 'high',
    description: 'Certificate uses a weak key size (RSA/DSA < 2048 bits, EC < 256 bits) or legacy signature algorithm (SHA-1/MD5/MD4/MD2).',
    remediation: 'Re-issue using RSA >= 2048 bits (or ECDSA P-256 / Ed25519) with SHA-256 or stronger.',
  },
  {
    id: 'TLS-005',
    category: 'certificate',
    title: 'Missing SAN, Broad Wildcard, or Self-Signed Certificate',
    defaultSeverity: 'medium',
    description: 'Certificate lacks a Subject Alternative Name (SAN), uses an overly broad wildcard, or is self-signed.',
    remediation: 'Issue CA-signed certificates with explicit dnsName/IP SAN entries and avoid top-level or multi-label wildcards.',
  },
  {
    id: 'TLS-006',
    category: 'secret',
    title: 'Unencrypted Private Key Committed in Repository',
    defaultSeverity: 'critical',
    description: 'Unencrypted PEM private key material or standalone private key/keystore artifact is committed in source control.',
    remediation: 'Revoke and rotate the exposed key immediately, remove it from git history, and store keys in a secret manager or vault.',
  },
  {
    id: 'TLS-007',
    category: 'protocol',
    title: 'Deprecated TLS/SSL Protocol Enabled',
    defaultSeverity: 'high',
    description: 'Configuration allows deprecated SSLv2, SSLv3, TLSv1.0, or TLSv1.1 protocol versions.',
    remediation: 'Restrict minimum TLS version to TLS 1.2 or TLS 1.3 across all servers, gateways, IaC templates, and runtimes.',
  },
  {
    id: 'TLS-008',
    category: 'cipher',
    title: 'Weak Cipher Suite Enabled',
    defaultSeverity: 'high',
    description: 'Configuration permits weak cipher suites (RC4, 3DES, DES, NULL, EXPORT, MD5, aNULL, eNULL, ADH, or weak CBC).',
    remediation: 'Use modern AEAD cipher suites only (ECDHE with AES-GCM or ChaCha20-Poly1305; TLS 1.3 default suites).',
  },
  {
    id: 'TLS-009',
    category: 'verification',
    title: 'Disabled TLS Certificate Verification',
    defaultSeverity: 'critical',
    description: 'Code or configuration disables X.509 certificate or hostname verification, enabling MITM attacks.',
    remediation: 'Re-enable strict certificate verification and configure a proper trust store / custom CA bundle instead of bypassing checks.',
  },
  {
    id: 'TLS-010',
    category: 'hsts',
    title: 'Missing or Weak HSTS Header',
    defaultSeverity: 'medium',
    description: 'HTTPS endpoint, ingress, or web server block is missing Strict-Transport-Security or uses max-age < 31536000.',
    remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.',
  },
  {
    id: 'TLS-011',
    category: 'transport',
    title: 'Plaintext HTTP Endpoint or Disabled HTTPS-Only Policy',
    defaultSeverity: 'high',
    description: 'Non-localhost plaintext http:// endpoint, Ingress without TLS, or cloud resource with HTTPS-only disabled.',
    remediation: 'Use https:// endpoints, enable httpsOnly / supportsHttpsTrafficOnly, and add spec.tls to Kubernetes Ingress.',
  },
  {
    id: 'TLS-012',
    category: 'sc081v3',
    title: 'cert-manager Renewal or SC-081v3 Readiness Issue',
    defaultSeverity: 'high',
    description: 'Kubernetes cert-manager Certificate is missing renewBefore, has duration > 2400h (100d), or uses HTTP-01 without automation readiness.',
    remediation: 'Set cert-manager duration <= 2400h (<= 1128h for 2029), configure renewBefore (~1/3 of duration), and verify solver readiness.',
  },
  {
    id: 'TLS-013',
    category: 'hardening',
    title: 'Missing OCSP Stapling or Weak DH Parameters',
    defaultSeverity: 'medium',
    description: 'TLS server block lacks OCSP stapling or configures Diffie-Hellman parameters smaller than 2048 bits.',
    remediation: 'Enable ssl_stapling / SSLUseStapling and generate DH parameters of at least 2048 bits (or prefer ECDHE).',
  },
  {
    id: 'TLS-014',
    category: 'sc081v3',
    title: 'Cloud Key Vault Certificate Policy SC-081v3 Violation',
    defaultSeverity: 'high',
    description: 'Azure Key Vault certificate policy sets validityInMonths > 3 (exceeds SC-081v3 100d limit) or disables auto-renewal.',
    remediation: 'Set validityInMonths to 3 or less (2 for 2029 47d readiness) and configure an AutoRenew lifetime action.',
  },
]);

export const RULE_MAP = new Map(RULE_CATALOG.map((r) => [r.id, r]));

export function createFinding(rule, overrides = {}) {
  return {
    ruleId: rule.id,
    category: rule.category,
    title: rule.title,
    severity: overrides.severity || rule.defaultSeverity,
    file: toPosixPath(overrides.file || ''),
    line: Math.max(1, Number(overrides.line) || 1),
    column: Math.max(1, Number(overrides.column) || 1),
    message: overrides.message || rule.description,
    evidence: overrides.evidence || '',
    remediation: overrides.remediation || rule.remediation,
    metadata: overrides.metadata || {},
  };
}
