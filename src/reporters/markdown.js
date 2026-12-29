import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass' || !report.failed;
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const profile = report.sc081Profile || { id: report.sc081Target || '2026', maxDays: 200, effectiveDate: '2026-03-15' };
  const lines = [];

  lines.push(`## ${icon} X.509 & TLS SC-081v3 Compliance Gate \u2014 **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| SC-081v3 Target | \`${escapeMarkdownCell(profile.id)}\` (max **${profile.maxDays}d**, effective ${escapeMarkdownCell(profile.effectiveDate)}) |`);
  lines.push(`| Warning Window | ${report.warnDays ?? 30} day(s) |`);
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'high')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${report.filesScanned ?? 0} |`);
  lines.push(`| Certificates Parsed | ${report.certsScanned ?? 0} |`);
  lines.push(`| Readiness Score | **${report.readinessScore ?? 100}/100** |`);
  lines.push(`| Findings | **${counts.total ?? 0}** (Critical: ${counts.critical ?? 0}, High: ${counts.high ?? 0}, Medium: ${counts.medium ?? 0}, Low: ${counts.low ?? 0}) |`);
  lines.push('| External Egress / PII | `false` / `false` |');
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push(`| SHA-256 Digest | \`${escapeMarkdownCell(report.reportDigestSha256 || '')}\` |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All X.509 certificate, CA/B Forum SC-081v3, and TLS configuration checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Location | Message | Remediation |');
  lines.push('| --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    let sevBadge;
    if (f.severity === 'critical') sevBadge = '\ud83d\udd34 critical';
    else if (f.severity === 'high') sevBadge = '\ud83d\udfe0 high';
    else if (f.severity === 'medium') sevBadge = '\ud83d\udfe1 medium';
    else sevBadge = '\ud83d\udd35 low';

    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    const message = escapeMarkdownCell(f.message);
    const remediation = escapeMarkdownCell(f.remediation || '-');
    lines.push(`| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${location} | ${message} | ${remediation} |`);
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use the JSON, CSV, or SARIF report for the full list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
