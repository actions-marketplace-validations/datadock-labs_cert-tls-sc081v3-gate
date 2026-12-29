import { escapeCsvCell } from '../core/utils.js';

const HEADERS = [
  'ruleId',
  'category',
  'severity',
  'file',
  'line',
  'evidence',
  'message',
  'remediation',
];

export function formatCsv(report) {
  const rows = [HEADERS.map(escapeCsvCell).join(',')];
  for (const f of report.findings || []) {
    rows.push(
      [
        f.ruleId || '',
        f.category || '',
        f.severity || '',
        f.file || '',
        f.line ?? 1,
        f.evidence || '',
        f.message || '',
        f.remediation || '',
      ]
        .map(escapeCsvCell)
        .join(','),
    );
  }
  // RFC 4180 CRLF line endings
  return `${rows.join('\r\n')}\r\n`;
}
