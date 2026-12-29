import { canonicalStringify, sha256Hex } from '../core/utils.js';

export function formatJson(report) {
  const payload = {
    schemaVersion: '1.0.0',
    tool: report.tool,
    status: report.status,
    failed: report.failed,
    timestamp: report.timestamp,
    durationMs: report.durationMs,
    sc081Target: report.sc081Target,
    sc081Profile: report.sc081Profile,
    warnDays: report.warnDays,
    failOn: report.failOn,
    strict: report.strict,
    gate: report.gate,
    filesScanned: report.filesScanned,
    certsScanned: report.certsScanned,
    readinessScore: report.readinessScore,
    counts: report.counts,
    disabledRules: report.disabledRules,
    externalEgress: false,
    piiCollected: false,
    reportDigestSha256: report.reportDigestSha256,
    certificates: report.certificates,
    findings: report.findings,
  };
  const sha256 = sha256Hex(canonicalStringify(payload));
  const envelope = {
    ...payload,
    integrity: {
      algorithm: 'SHA-256',
      sha256,
    },
  };
  return `${JSON.stringify(envelope, null, 2)}\n`;
}
