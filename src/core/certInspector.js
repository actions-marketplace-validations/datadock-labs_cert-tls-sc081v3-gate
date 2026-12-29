import crypto from 'node:crypto';
import {
  REDACTED,
  extractX509SignatureOid,
  getExtension,
  isProductionPath,
  lineNumberAt,
  normalizeSc081Target,
} from './utils.js';
import {
  RULE_MAP,
  SC081V3_ORDER,
  SC081V3_PROFILES,
  createFinding,
} from './rules.js';

export const CERT_EXTENSIONS = new Set(['.pem', '.crt', '.cer', '.der', '.chain', '.ca-bundle']);
export const KEY_FILE_EXTENSIONS = new Set(['.key']);
export const KEYSTORE_EXTENSIONS = new Set(['.jks', '.p12', '.pfx', '.keystore']);

const MS_PER_DAY = 86_400_000;

// Build PEM markers dynamically so static secret scanners do not false-positive on detector source.
const PEM_BEGIN_MARKER = '-----' + 'BEGIN ';
const PEM_END_MARKER = '-----' + 'END ';
const PEM_CERT_BLOCK_RE = new RegExp(
  `${PEM_BEGIN_MARKER}CERTIFICATE-----[\\s\\S]*?${PEM_END_MARKER}CERTIFICATE-----`,
  'g',
);
const PEM_PRIVATE_KEY_RE = new RegExp(
  `${PEM_BEGIN_MARKER}(?:RSA |EC |DSA |OPENSSH )?PRIVATE${' '}KEY-----`,
  'g',
);

const WEAK_SIGNATURE_OIDS = Object.freeze({
  '1.2.840.113549.1.1.2': 'md2WithRSAEncryption',
  '1.2.840.113549.1.1.3': 'md4WithRSAEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.10040.4.3': 'dsa-with-sha1',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.3.14.3.2.29': 'sha1WithRSA',
});

const EC_CURVE_BITS = Object.freeze({
  prime192v1: 192,
  secp192r1: 192,
  secp192k1: 192,
  secp224r1: 224,
  secp224k1: 224,
  sect163k1: 163,
  sect163r1: 163,
  sect163r2: 163,
  sect193r1: 193,
  sect193r2: 193,
  sect233k1: 233,
  sect233r1: 233,
  sect239k1: 239,
  brainpoolP160r1: 160,
  brainpoolP160t1: 160,
  brainpoolP192r1: 192,
  brainpoolP192t1: 192,
  brainpoolP224r1: 224,
  brainpoolP224t1: 224,
  prime256v1: 256,
  secp256r1: 256,
  secp256k1: 256,
  brainpoolP256r1: 256,
  secp384r1: 384,
  brainpoolP384r1: 384,
  secp521r1: 521,
  brainpoolP512r1: 512,
});

export function isCertificateFile(filePath) {
  return CERT_EXTENSIONS.has(getExtension(filePath));
}

export function isKeyOrKeystoreFile(filePath) {
  const ext = getExtension(filePath);
  return KEY_FILE_EXTENSIONS.has(ext) || KEYSTORE_EXTENSIONS.has(ext);
}

function inferBitsFromCurveName(curve) {
  const m = String(curve || '').match(/(\d{3})/);
  return m ? Number(m[1]) : -1;
}

function getKeyInfo(publicKey) {
  if (!publicKey) return { alg: 'UNKNOWN', bits: -1, curve: '' };
  const keyType = String(publicKey.asymmetricKeyType || '').toLowerCase();
  const details = publicKey.asymmetricKeyDetails || {};
  if (keyType === 'rsa' || keyType === 'rsa-pss') {
    return { alg: 'RSA', bits: Number(details.modulusLength) || -1, curve: '' };
  }
  if (keyType === 'dsa') {
    return { alg: 'DSA', bits: Number(details.modulusLength) || -1, curve: '' };
  }
  if (keyType === 'ec') {
    const curve = String(details.namedCurve || '');
    const bits = EC_CURVE_BITS[curve] || inferBitsFromCurveName(curve);
    return { alg: 'EC', bits, curve };
  }
  if (keyType === 'ed25519') return { alg: 'ED25519', bits: 256, curve: 'ed25519' };
  if (keyType === 'ed448') return { alg: 'ED448', bits: 448, curve: 'ed448' };
  return { alg: keyType.toUpperCase() || 'UNKNOWN', bits: -1, curve: '' };
}

function parseSanEntries(subjectAltName) {
  if (!subjectAltName) return [];
  return String(subjectAltName)
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((entry) => {
      const idx = entry.indexOf(':');
      if (idx === -1) return { type: 'OTHER', value: entry };
      return {
        type: entry.slice(0, idx).trim().toUpperCase(),
        value: entry.slice(idx + 1).trim(),
      };
    });
}

function isOverlyBroadWildcard(dnsName) {
  const val = String(dnsName || '').trim().toLowerCase();
  if (!val.includes('*')) return false;
  if (val === '*' || val === '*.*') return true;
  const labels = val.split('.');
  if (labels.filter((l) => l.includes('*')).length > 1) return true;
  if (labels.length < 3 && labels[0] === '*') return true;
  if (labels[0] !== '*') return true;
  return false;
}

function normalizeDn(dn) {
  return String(dn || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .sort()
    .join(', ');
}

function sc081NextStep(validityDays) {
  if (validityDays <= 47) return 'Ready for all SC-081v3 phases including 47d (15 Mar 2029).';
  if (validityDays <= 100) return 'Meets 2026 (200d) and 2027 (100d); plan automated renewal for 2029 (47d).';
  if (validityDays <= 200) return 'Meets 2026 (200d); shorten to <= 100d by 15 Mar 2027 and <= 47d by 15 Mar 2029.';
  return 'Exceeds 200d (Mar 2026), 100d (15 Mar 2027), and 47d (15 Mar 2029) limits.';
}

export function evaluateX509Certificate(x509, options = {}) {
  const filePath = options.filePath || 'certificate.pem';
  const line = options.line || 1;
  const nowMs = options.now instanceof Date ? options.now.getTime() : Date.now();
  const warnDays = Number.isFinite(Number(options.warnDays)) ? Math.max(0, Number(options.warnDays)) : 30;
  const sc081Target = normalizeSc081Target(options.sc081Target || '2026');
  const profile = SC081V3_PROFILES[sc081Target];

  const validFromMs = Date.parse(x509.validFrom);
  const validToMs = Date.parse(x509.validTo);
  const validityMs = validToMs - validFromMs;
  const validityDays = Math.round((validityMs / MS_PER_DAY) * 10) / 10;
  const daysRemaining = Math.floor((validToMs - nowMs) / MS_PER_DAY);
  const keyInfo = getKeyInfo(x509.publicKey);
  const sigOid = extractX509SignatureOid(Buffer.from(x509.raw));
  const weakSigName = WEAK_SIGNATURE_OIDS[sigOid] || '';
  const selfSigned = normalizeDn(x509.subject) === normalizeDn(x509.issuer);
  const sanEntries = parseSanEntries(x509.subjectAltName);
  const inProd = isProductionPath(filePath);

  const baseMeta = {
    subject: x509.subject,
    issuer: x509.issuer,
    serialNumber: x509.serialNumber,
    fingerprint256: x509.fingerprint256 || '',
    validFrom: new Date(validFromMs).toISOString(),
    validTo: new Date(validToMs).toISOString(),
    validityDays,
    daysRemaining,
    keyAlg: keyInfo.alg,
    keyBits: keyInfo.bits,
    ...(keyInfo.curve ? { keyCurve: keyInfo.curve } : {}),
    sigOid,
    selfSigned,
  };

  const findings = [];

  // TLS-001: Expired X.509 certificate
  if (nowMs > validToMs) {
    const expiredDays = Math.max(0, Math.floor((nowMs - validToMs) / MS_PER_DAY));
    findings.push(
      createFinding(RULE_MAP.get('TLS-001'), {
        file: filePath,
        line,
        evidence: `validTo=${baseMeta.validTo}`,
        message: `X.509 certificate expired ${expiredDays} day(s) ago (validTo=${baseMeta.validTo}).`,
        metadata: { ...baseMeta, expiredDays },
      }),
    );
  } else if (nowMs >= validFromMs && daysRemaining <= warnDays) {
    // TLS-002: Expiring within warnDays
    findings.push(
      createFinding(RULE_MAP.get('TLS-002'), {
        file: filePath,
        line,
        evidence: `daysRemaining=${daysRemaining} <= ${warnDays}d`,
        message: `X.509 certificate expires in ${daysRemaining} day(s) (threshold: ${warnDays}d, validTo=${baseMeta.validTo}).`,
        metadata: { ...baseMeta, warnDays },
      }),
    );
  }

  // TLS-003: CA/B Forum SC-081v3 validity violation
  if (validityMs > profile.maxDays * MS_PER_DAY) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-003'), {
        file: filePath,
        line,
        evidence: `validity=${validityDays}d > ${profile.maxDays}d (${profile.id})`,
        message: `Certificate validity (${validityDays}d) exceeds CA/B Forum SC-081v3 target ${profile.id} (max ${profile.maxDays}d, effective ${profile.effectiveDate}). ${sc081NextStep(validityDays)}`,
        remediation: `Issue certificates with validity <= ${profile.maxDays} days for SC-081v3 target ${profile.id} (effective ${profile.effectiveDate}) and automate renewal.`,
        metadata: {
          ...baseMeta,
          sc081Target: profile.id,
          sc081MaxDays: profile.maxDays,
          sc081EffectiveDate: profile.effectiveDate,
        },
      }),
    );
  }

  // TLS-004: Weak cryptographic signature or key
  const weakReasons = [];
  if (keyInfo.bits > 0) {
    if ((keyInfo.alg === 'RSA' || keyInfo.alg === 'DSA') && keyInfo.bits < 2048) {
      weakReasons.push(`weak ${keyInfo.alg} key (${keyInfo.bits} bits < 2048)`);
    } else if (keyInfo.alg === 'EC' && keyInfo.bits < 256) {
      weakReasons.push(`weak EC curve (${keyInfo.curve || keyInfo.bits} < 256 bits)`);
    }
  }
  if (weakSigName) {
    weakReasons.push(`weak signature algorithm (${weakSigName}, OID ${sigOid})`);
  }
  if (weakReasons.length > 0) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-004'), {
        file: filePath,
        line,
        evidence: weakReasons.join('; '),
        message: `Weak cryptography in X.509 certificate: ${weakReasons.join('; ')}.`,
        metadata: { ...baseMeta, weakReasons },
      }),
    );
  }

  // TLS-005: Missing SAN, overly broad wildcard, or self-signed certificate
  const broadWildcards = sanEntries
    .filter((entry) => entry.type === 'DNS' && isOverlyBroadWildcard(entry.value))
    .map((entry) => entry.value);

  if (sanEntries.length === 0) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-005'), {
        file: filePath,
        line,
        evidence: 'missing SAN extension',
        message: 'X.509 certificate is missing the Subject Alternative Name (SAN) extension.',
        metadata: { ...baseMeta, check: 'missing-san' },
      }),
    );
  } else if (broadWildcards.length > 0) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-005'), {
        file: filePath,
        line,
        evidence: broadWildcards.join(', '),
        message: `X.509 certificate uses overly broad wildcard SAN(s): ${broadWildcards.join(', ')}.`,
        metadata: { ...baseMeta, check: 'broad-wildcard', broadWildcards },
      }),
    );
  }

  if (selfSigned) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-005'), {
        file: filePath,
        line,
        severity: inProd ? 'high' : 'medium',
        evidence: 'subject === issuer',
        message: inProd
          ? `Self-signed X.509 certificate detected in production path '${filePath}'.`
          : 'Self-signed X.509 certificate detected (subject equals issuer).',
        metadata: { ...baseMeta, check: 'self-signed', productionPath: inProd },
      }),
    );
  }

  const sc081Readiness = {};
  for (const phaseId of SC081V3_ORDER) {
    const phase = SC081V3_PROFILES[phaseId];
    sc081Readiness[phaseId] = {
      compliant: validityMs <= phase.maxDays * MS_PER_DAY,
      maxDays: phase.maxDays,
      effectiveDate: phase.effectiveDate,
    };
  }

  return {
    findings,
    certificate: {
      file: filePath,
      line,
      subject: x509.subject,
      issuer: x509.issuer,
      validFrom: baseMeta.validFrom,
      validTo: baseMeta.validTo,
      validityDays,
      daysRemaining,
      keyAlg: keyInfo.alg,
      keyBits: keyInfo.bits,
      sigOid,
      selfSigned,
      hasSan: sanEntries.length > 0,
      sc081Readiness,
    },
  };
}

export function inspectPemContent(filePath, content, options = {}) {
  const findings = [];
  const certificates = [];
  const text = String(content ?? '');

  // TLS-006: Unencrypted private key committed in repo — ALWAYS mask body as [REDACTED]
  PEM_PRIVATE_KEY_RE.lastIndex = 0;
  let keyMatch;
  while ((keyMatch = PEM_PRIVATE_KEY_RE.exec(text)) !== null) {
    const line = lineNumberAt(text, keyMatch.index);
    findings.push(
      createFinding(RULE_MAP.get('TLS-006'), {
        file: filePath,
        line,
        evidence: REDACTED,
        message: `Unencrypted private key committed in '${filePath}' at line ${line} (${REDACTED}).`,
        metadata: { artifactType: 'pem-private-key', body: REDACTED },
      }),
    );
  }

  // Parse all PEM certificate blocks via Node.js built-in crypto.X509Certificate
  PEM_CERT_BLOCK_RE.lastIndex = 0;
  let certMatch;
  while ((certMatch = PEM_CERT_BLOCK_RE.exec(text)) !== null) {
    const line = lineNumberAt(text, certMatch.index);
    try {
      const x509 = new crypto.X509Certificate(certMatch[0]);
      const evaluated = evaluateX509Certificate(x509, {
        ...options,
        filePath,
        line,
      });
      findings.push(...evaluated.findings);
      certificates.push(evaluated.certificate);
    } catch {
      findings.push(
        createFinding(RULE_MAP.get('TLS-005'), {
          file: filePath,
          line,
          severity: 'medium',
          evidence: 'malformed PEM certificate block',
          message: `Unable to parse X.509 PEM certificate block at line ${line}.`,
          remediation: 'Verify the PEM block contains valid base64-encoded X.509 DER data.',
          metadata: { check: 'parse-error' },
        }),
      );
    }
  }

  return { findings, certificates };
}

export function inspectCertificateOrKeyBuffer(filePath, buffer, options = {}) {
  const ext = getExtension(filePath);
  const findings = [];
  const certificates = [];

  if (KEYSTORE_EXTENSIONS.has(ext)) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-006'), {
        file: filePath,
        line: 1,
        evidence: REDACTED,
        message: `Keystore/private-key archive committed in '${filePath}' (${ext}, ${REDACTED}).`,
        metadata: { artifactType: ext.slice(1), body: REDACTED },
      }),
    );
    return { findings, certificates };
  }

  if (KEY_FILE_EXTENSIONS.has(ext)) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-006'), {
        file: filePath,
        line: 1,
        evidence: REDACTED,
        message: `Unencrypted private key file committed in '${filePath}' (${REDACTED}).`,
        metadata: { artifactType: 'key-file', body: REDACTED },
      }),
    );
    return { findings, certificates };
  }

  const asText = buffer.toString('utf8');
  if (asText.includes(PEM_BEGIN_MARKER)) {
    return inspectPemContent(filePath, asText, options);
  }

  if (isCertificateFile(filePath) && buffer.length > 0 && buffer[0] === 0x30) {
    try {
      const x509 = new crypto.X509Certificate(buffer);
      const evaluated = evaluateX509Certificate(x509, {
        ...options,
        filePath,
        line: 1,
      });
      findings.push(...evaluated.findings);
      certificates.push(evaluated.certificate);
    } catch {
      // Ignore unrecognized binary files
    }
  }

  return { findings, certificates };
}
