import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const REDACTED = '[REDACTED]';
export const DEFAULT_POLICY_FILENAME = '.datadock-policy.json';

export const DEFAULT_IGNORE_PATHS = Object.freeze([
  '.git',
  'node_modules',
  'dist',
  'build',
  'out',
  'bin',
  'obj',
  'target',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  '.terraform',
  '.next',
  '.cache',
]);

export const IGNORED_DIRS = new Set(DEFAULT_IGNORE_PATHS);

export const DEFAULT_POLICY = Object.freeze({
  warnDays: 30,
  sc081Target: '2026',
  failOn: 'high',
  strict: false,
  disableRules: [],
  ignorePaths: [],
});

export const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  none: 0,
});

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function toPosixPath(p) {
  return String(p || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getExtension(filePath) {
  const base = path.basename(String(filePath || ''));
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot).toLowerCase();
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

export function lineNumberAt(text, index) {
  if (!index || index <= 0) return 1;
  let line = 1;
  const limit = Math.min(index, text.length);
  for (let i = 0; i < limit; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function normalizeSeverity(sev, fallback = 'medium') {
  const s = String(sev || '').trim().toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high' || s === 'error') return 'high';
  if (s === 'medium' || s === 'warning' || s === 'warn') return 'medium';
  if (s === 'low' || s === 'info' || s === 'note') return 'low';
  if (s === 'none' || s === 'off' || s === 'never') return 'none';
  return fallback;
}

export function parseStrictSeverity(raw) {
  const normalized = normalizeSeverity(raw, '');
  if (!normalized) {
    throw new ConfigError(
      `Invalid 'fail-on' value: '${raw}'. Expected 'critical', 'high' ('error'), 'medium' ('warning'), 'low', or 'none'.`,
    );
  }
  return normalized;
}

export function severityRank(sev) {
  return SEVERITY_RANK[normalizeSeverity(sev, 'none')] ?? 0;
}

export function normalizeSc081Target(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === '2029' || s === '47d' || s === '47') return '2029';
  if (s === '2027' || s === '100d' || s === '100') return '2027';
  if (s === '2026' || s === '200d' || s === '200') return '2026';
  return '2026';
}

export function parseStrictSc081Target(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === '2029' || s === '47d' || s === '47') return '2029';
  if (s === '2027' || s === '100d' || s === '100') return '2027';
  if (s === '2026' || s === '200d' || s === '200') return '2026';
  throw new ConfigError(
    `Invalid 'sc081-target' value: '${raw}'. Expected '2026' (200d), '2027' (100d), or '2029' (47d).`,
  );
}

export function parseStrictWarnDays(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || String(raw).trim() === '') {
    throw new ConfigError(
      `Invalid 'warn-days' value: '${raw}'. Expected a non-negative integer.`,
    );
  }
  return Math.floor(n);
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = severityRank(b.severity) - severityRank(a.severity);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = (a.line || 0) - (b.line || 0);
    if (lineDiff !== 0) return lineDiff;
    const ruleDiff = String(a.ruleId || '').localeCompare(String(b.ruleId || ''));
    if (ruleDiff !== 0) return ruleDiff;
    return String(a.message || '').localeCompare(String(b.message || ''));
  });
}

function wildcardToRegExp(pattern) {
  const escaped = String(pattern)
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '__GLOBSTAR__')
    .replace(/\*/g, '[^/]*')
    .replace(/__GLOBSTAR__/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

export function isPathIgnored(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath).replace(/^\/+/, '');
  if (!normalized) return false;
  const segments = normalized.split('/');
  for (const rawPattern of ignorePaths) {
    const pattern = toPosixPath(rawPattern).replace(/^\/+/, '').replace(/\/+$/, '');
    if (!pattern) continue;
    if (normalized === pattern || normalized.startsWith(`${pattern}/`)) {
      return true;
    }
    if (!pattern.includes('/') && !pattern.includes('*') && segments.includes(pattern)) {
      return true;
    }
    if (pattern.includes('*')) {
      const regex = wildcardToRegExp(pattern);
      if (regex.test(normalized) || (!pattern.includes('/') && segments.some((s) => regex.test(s)))) {
        return true;
      }
    }
  }
  return false;
}

export function redactSecrets(text) {
  const pemBegin = '-----' + 'BEGIN ';
  const pemEnd = '-----' + 'END ';
  const pemBlockRe = new RegExp(
    `${pemBegin}[A-Z0-9 ]+-----[\\s\\S]*?${pemEnd}[A-Z0-9 ]+-----`,
    'g',
  );
  return String(text || '')
    .replace(pemBlockRe, REDACTED)
    .replace(/(password|pwd|storepass|keypass|secret|clientsecret)\s*[:=]\s*[^;\s"']+/gi, `$1=${REDACTED}`);
}

export function loadPolicy(targetPath, configPath = '', options = {}) {
  const policy = {
    warnDays: DEFAULT_POLICY.warnDays,
    sc081Target: DEFAULT_POLICY.sc081Target,
    failOn: DEFAULT_POLICY.failOn,
    strict: DEFAULT_POLICY.strict,
    disableRules: [],
    ignorePaths: [],
    loadedFrom: null,
  };

  const baseDir = fs.existsSync(targetPath) && fs.statSync(targetPath).isFile()
    ? path.dirname(targetPath)
    : targetPath;

  const explicit = Boolean(configPath && String(configPath).trim() !== '');
  let candidate = '';
  if (explicit) {
    const rawCfg = String(configPath).trim();
    candidate = path.isAbsolute(rawCfg)
      ? rawCfg
      : path.resolve(options.workspaceRoot || baseDir, rawCfg);
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
      throw new ConfigError(`Config file not found: '${candidate}'.`);
    }
  } else {
    const defaultCandidate = path.resolve(baseDir, DEFAULT_POLICY_FILENAME);
    if (fs.existsSync(defaultCandidate) && fs.statSync(defaultCandidate).isFile()) {
      candidate = defaultCandidate;
    }
  }

  if (!candidate) return policy;

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(candidate, 'utf8'));
  } catch (err) {
    throw new ConfigError(`Invalid JSON in config file '${candidate}': ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigError(`Config file '${candidate}' must contain a JSON object.`);
  }

  policy.loadedFrom = candidate;
  if (parsed.warnDays !== undefined && parsed.warnDays !== null && String(parsed.warnDays).trim() !== '') {
    policy.warnDays = parseStrictWarnDays(parsed.warnDays);
  }
  if (parsed.sc081Target !== undefined && parsed.sc081Target !== null && String(parsed.sc081Target).trim() !== '') {
    policy.sc081Target = parseStrictSc081Target(parsed.sc081Target);
  }
  const rawFailOn = parsed.failOn !== undefined ? parsed.failOn : parsed.failOnSeverity;
  if (rawFailOn !== undefined && rawFailOn !== null && String(rawFailOn).trim() !== '') {
    policy.failOn = parseStrictSeverity(rawFailOn);
  }
  if (parsed.strict !== undefined) {
    policy.strict = Boolean(parsed.strict);
  }
  const rawDisable = Array.isArray(parsed.disableRules)
    ? parsed.disableRules
    : (Array.isArray(parsed.ignoredRules) ? parsed.ignoredRules : []);
  policy.disableRules = rawDisable.map((r) => String(r).trim().toUpperCase()).filter(Boolean);

  const rawIgnore = Array.isArray(parsed.ignorePaths)
    ? parsed.ignorePaths
    : (Array.isArray(parsed.ignoredPaths) ? parsed.ignoredPaths : []);
  policy.ignorePaths = rawIgnore.map((p) => String(p).trim()).filter(Boolean);

  return policy;
}

export function walkFiles(rootDir, ignorePaths = []) {
  const results = [];
  if (!fs.existsSync(rootDir)) return results;

  const stat = fs.statSync(rootDir);
  if (stat.isFile()) {
    return [{ absPath: rootDir, relPath: toPosixPath(path.basename(rootDir)) }];
  }

  const stack = [rootDir];
  while (stack.length > 0) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        const absSub = path.join(dir, entry.name);
        const relSub = toPosixPath(path.relative(rootDir, absSub));
        if (isPathIgnored(relSub, ignorePaths)) continue;
        stack.push(absSub);
      } else if (entry.isFile()) {
        const absFile = path.join(dir, entry.name);
        const relFile = toPosixPath(path.relative(rootDir, absFile));
        if (isPathIgnored(relFile, ignorePaths)) continue;
        results.push({ absPath: absFile, relPath: relFile });
      }
    }
  }

  results.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return results;
}

export function isBinaryBuffer(buffer) {
  const checkLen = Math.min(buffer.length, 4096);
  for (let i = 0; i < checkLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function isProductionPath(filePath) {
  const posix = toPosixPath(filePath).toLowerCase();
  return /(?:^|\/)(?:prod|production|live|prd|ingress|edge|public|gateway)(?:\/|$|\.|[-_])/.test(posix);
}

/**
 * Pure-JS ASN.1 DER TLV parser for X.509 signatureAlgorithm OID extraction.
 * Works identically on Node.js 18, 20, 22, 24+ without external binaries.
 */
export function readDerElement(buf, offset) {
  if (!Buffer.isBuffer(buf) || offset >= buf.length) return null;
  const tag = buf[offset];
  if (offset + 1 >= buf.length) return null;
  const lenByte = buf[offset + 1];
  let headerLen = 2;
  let length = 0;

  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > buf.length) {
      return null;
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = (length << 8) | buf[offset + 2 + i];
    }
    length >>>= 0;
    headerLen = 2 + numOctets;
  }

  const contentStart = offset + headerLen;
  const contentEnd = contentStart + length;
  if (contentEnd > buf.length) return null;

  return { tag, headerLen, length, contentStart, contentEnd, end: contentEnd };
}

export function decodeDerOid(buf, start, end) {
  if (!Buffer.isBuffer(buf) || start >= end) return '';
  const first = buf[start];
  const parts = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let i = start + 1; i < end; i += 1) {
    const byte = buf[i];
    value = value * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

export function extractX509SignatureOid(derBuffer) {
  const outer = readDerElement(derBuffer, 0);
  if (!outer || outer.tag !== 0x30) return '';
  const tbs = readDerElement(derBuffer, outer.contentStart);
  if (!tbs) return '';
  const sigAlgSeq = readDerElement(derBuffer, tbs.end);
  if (!sigAlgSeq || sigAlgSeq.tag !== 0x30) return '';
  const oidEl = readDerElement(derBuffer, sigAlgSeq.contentStart);
  if (!oidEl || oidEl.tag !== 0x06) return '';
  return decodeDerOid(derBuffer, oidEl.contentStart, oidEl.contentEnd);
}

export function escapeCsvCell(value) {
  let s = String(value ?? '').replace(/\r\n/g, ' ').replace(/[\r\n]/g, ' ');
  // OWASP / CWE-1236 formula injection neutralization
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

export function escapeGitHubAnnotationValue(value) {
  return String(value || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
