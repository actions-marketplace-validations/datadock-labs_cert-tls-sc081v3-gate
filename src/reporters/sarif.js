import { RULE_CATALOG } from '../core/rules.js';
import { PRIVACY_URL, TOOL_NAME, TOOL_URI, TOOL_VERSION } from '../core/engine.js';
import { toPosixPath } from '../core/utils.js';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

export function sarifLevel(severity) {
  if (severity === 'critical' || severity === 'high' || severity === 'error') return 'error';
  if (severity === 'medium' || severity === 'warning') return 'warning';
  return 'note';
}

export function formatSarif(report, rules = RULE_CATALOG) {
  const driverRules = rules.map((rule) => ({
    id: rule.id,
    name: rule.title.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    helpUri: PRIVACY_URL,
    defaultConfiguration: {
      level: sarifLevel(rule.defaultSeverity),
    },
    properties: {
      category: rule.category,
      tags: ['security', 'tls', 'x509', 'sc-081v3', rule.category],
    },
  }));

  const ruleIndexById = new Map(driverRules.map((rule, idx) => [rule.id, idx]));

  const results = (report.findings || []).map((finding) => {
    const result = {
      ruleId: finding.ruleId,
      level: sarifLevel(finding.severity),
      message: {
        text: finding.remediation
          ? `${finding.message} Remediation: ${finding.remediation}`
          : finding.message,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toPosixPath(finding.file || '.'),
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: Number.isInteger(finding.line) && finding.line > 0 ? finding.line : 1,
              startColumn: Number.isInteger(finding.column) && finding.column > 0 ? finding.column : 1,
            },
          },
        },
      ],
      properties: {
        severity: finding.severity,
        category: finding.category,
        evidence: finding.evidence || '',
      },
    };

    if (ruleIndexById.has(finding.ruleId)) {
      result.ruleIndex = ruleIndexById.get(finding.ruleId);
    }

    return result;
  });

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: report.tool?.name || TOOL_NAME,
            version: report.tool?.version || TOOL_VERSION,
            informationUri: report.tool?.informationUri || TOOL_URI,
            rules: driverRules,
          },
        },
        properties: {
          externalEgress: false,
          piiCollected: false,
          sc081Target: report.sc081Target || '2026',
          sc081MaxDays: report.sc081Profile?.maxDays ?? 200,
          warnDays: report.warnDays ?? 30,
          gateStatus: report.gate?.status || (report.failed ? 'FAIL' : 'PASS'),
          readinessScore: report.readinessScore ?? 100,
          certsScanned: report.certsScanned ?? 0,
          reportDigestSha256: report.reportDigestSha256 || '',
        },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
