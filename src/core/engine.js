import fs from 'node:fs';
import path from 'node:path';
import {
  canonicalStringify,
  isBinaryBuffer,
  loadPolicy,
  parseStrictSc081Target,
  parseStrictSeverity,
  parseStrictWarnDays,
  severityRank,
  sha256Hex,
  sortFindings,
  walkFiles,
} from './utils.js';
import { RULE_CATALOG, SC081V3_PROFILES } from './rules.js';
import {
  inspectCertificateOrKeyBuffer,
  inspectPemContent,
  isCertificateFile,
  isKeyOrKeystoreFile,
} from './certInspector.js';
import {
  inspectTlsConfigContent,
  isTlsConfigFile,
} from './configInspector.js';

export const TOOL_NAME = 'DataDock X.509 & TLS SC-081v3 Compliance Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/cert-tls-sc081v3-gate';
export const PRIVACY_URL = 'https://datadock-labs.github.io/privacy/github-cert-tls-gate.html';
export { RULE_CATALOG };

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const PEM_BEGIN_MARKER = '-----' + 'BEGIN ';

export function computeReadinessScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') penalty += 25;
    else if (f.severity === 'high') penalty += 15;
    else if (f.severity === 'medium') penalty += 6;
    else if (f.severity === 'low') penalty += 2;
  }
  return Math.max(0, Math.min(100, 100 - penalty));
}

export function shouldFailGate({ counts, failOn = 'high', strict = false }) {
  const threshold = parseStrictSeverity(failOn);
  if (threshold === 'none') return { failed: false, blockingCount: 0, threshold };
  if (strict) {
    const blockingCount = counts.total ?? 0;
    return { failed: blockingCount > 0, blockingCount, threshold: 'low' };
  }
  const rank = severityRank(threshold);
  let blockingCount = 0;
  if (rank <= severityRank('critical')) blockingCount += counts.critical ?? 0;
  if (rank <= severityRank('high')) blockingCount += counts.high ?? 0;
  if (rank <= severityRank('medium')) blockingCount += counts.medium ?? 0;
  if (rank <= severityRank('low')) blockingCount += counts.low ?? 0;
  return { failed: blockingCount > 0, blockingCount, threshold };
}

export function runScan(options = {}) {
  const startMs = Date.now();
  const targetPath = path.resolve(options.targetPath || process.cwd());
  const configInput = options.configPath ?? options.policyFile ?? '';
  const policy = loadPolicy(targetPath, configInput, {
    workspaceRoot: options.workspaceRoot,
  });

  const warnDays = options.warnDays !== undefined && options.warnDays !== null && String(options.warnDays).trim() !== ''
    ? parseStrictWarnDays(options.warnDays)
    : policy.warnDays;
  const sc081Target = options.sc081Target !== undefined && options.sc081Target !== null && String(options.sc081Target).trim() !== ''
    ? parseStrictSc081Target(options.sc081Target)
    : policy.sc081Target;
  const failOn = options.failOn !== undefined && options.failOn !== null && String(options.failOn).trim() !== ''
    ? parseStrictSeverity(options.failOn)
    : policy.failOn;
  const strict = options.strict !== undefined ? Boolean(options.strict) : Boolean(policy.strict);

  const rawDisableList = Array.isArray(options.disableRules)
    ? options.disableRules
    : (typeof options.disableRules === 'string' && options.disableRules.trim()
      ? options.disableRules.split(',')
      : []);
  const disableRules = new Set(
    [
      ...(policy.disableRules || []),
      ...rawDisableList.map((r) => String(r).trim().toUpperCase()),
    ].filter(Boolean),
  );
  const ignorePaths = [
    ...(policy.ignorePaths || []),
    ...(Array.isArray(options.ignorePaths) ? options.ignorePaths : []),
  ];

  const now = options.now instanceof Date ? options.now : new Date();
  const profile = SC081V3_PROFILES[sc081Target];

  const files = walkFiles(targetPath, ignorePaths);
  const rawFindings = [];
  const certificates = [];
  let filesScanned = 0;

  for (const file of files) {
    let stat;
    try {
      stat = fs.statSync(file.absPath);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) continue;

    const isCert = isCertificateFile(file.relPath);
    const isKey = isKeyOrKeystoreFile(file.relPath);
    const isConfig = isTlsConfigFile(file.relPath);
    if (!isCert && !isKey && !isConfig) continue;

    let buffer;
    try {
      buffer = fs.readFileSync(file.absPath);
    } catch {
      continue;
    }
    filesScanned += 1;

    if (isCert || isKey) {
      const res = inspectCertificateOrKeyBuffer(file.relPath, buffer, {
        now,
        warnDays,
        sc081Target,
      });
      rawFindings.push(...res.findings);
      certificates.push(...res.certificates);
      continue;
    }

    if (isBinaryBuffer(buffer)) continue;
    const text = buffer.toString('utf8');

    // Also catch embedded PEM private keys or inline certs inside config/code files
    if (text.includes(PEM_BEGIN_MARKER)) {
      const pemRes = inspectPemContent(file.relPath, text, {
        now,
        warnDays,
        sc081Target,
      });
      rawFindings.push(...pemRes.findings);
      certificates.push(...pemRes.certificates);
    }

    if (isConfig) {
      rawFindings.push(
        ...inspectTlsConfigContent(file.relPath, text, { sc081Target }),
      );
    }
  }

  const findings = sortFindings(
    rawFindings.filter((f) => !disableRules.has(String(f.ruleId || '').toUpperCase())),
  );

  const counts = {
    total: findings.length,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    errors: 0,
    warnings: 0,
  };
  for (const f of findings) {
    if (f.severity === 'critical') {
      counts.critical += 1;
      counts.errors += 1;
    } else if (f.severity === 'high') {
      counts.high += 1;
      counts.errors += 1;
    } else if (f.severity === 'medium') {
      counts.medium += 1;
      counts.warnings += 1;
    } else if (f.severity === 'low') {
      counts.low += 1;
      counts.warnings += 1;
    }
  }

  const gateEval = shouldFailGate({ counts, failOn, strict });
  const status = gateEval.failed ? 'fail' : 'pass';
  const readinessScore = computeReadinessScore(findings);
  const durationMs = Math.max(0, Date.now() - startMs);

  const digestPayload = {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    sc081Target,
    warnDays,
    failOn,
    strict,
    counts,
    findings,
  };
  const reportDigestSha256 = sha256Hex(canonicalStringify(digestPayload));

  return {
    tool: { name: TOOL_NAME, version: TOOL_VERSION, informationUri: TOOL_URI },
    status,
    failed: gateEval.failed,
    timestamp: now.toISOString(),
    durationMs,
    targetPath,
    sc081Target,
    sc081Profile: profile,
    warnDays,
    failOn,
    strict,
    policyFileUsed: policy.loadedFrom,
    disabledRules: Array.from(disableRules).sort(),
    filesScanned,
    certsScanned: certificates.length,
    certificates,
    counts,
    readinessScore,
    gate: {
      status: status.toUpperCase(),
      blockingCount: gateEval.blockingCount,
      threshold: gateEval.threshold,
    },
    externalEgress: false,
    piiCollected: false,
    findings,
    reportDigestSha256,
  };
}
