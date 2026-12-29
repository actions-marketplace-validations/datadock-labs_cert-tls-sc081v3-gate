import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  ConfigError,
  REDACTED,
  RULE_CATALOG,
  SARIF_SCHEMA,
  SARIF_VERSION,
  canonicalStringify,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  loadPolicy,
  runScan,
  sha256Hex,
  shouldFailGate,
} from '../src/index.js';
import {
  createTestCertificate,
  makeTempDir,
  syntheticPrivateKeyText,
  writeFiles,
} from './helpers/cert-factory.mjs';

const DAY_MS = 86_400_000;
const FIXED_NOW = new Date('2026-12-29T12:00:00Z');

describe('Engine, Policy Configuration & Reporters', () => {
  it('loads default .datadock-policy.json automatically from target directory', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    writeFiles(dir, {
      '.datadock-policy.json': JSON.stringify({
        warnDays: 15,
        sc081Target: '2029',
        failOn: 'medium',
        disableRules: ['TLS-013'],
        ignorePaths: ['vendor-certs'],
      }),
      'vendor-certs/bad.key': 'ignored',
      'nginx.conf': 'server {\n  listen 443 ssl;\n  add_header Strict-Transport-Security "max-age=31536000";\n}\n',
    });

    const report = runScan({ targetPath: dir, now: FIXED_NOW });
    assert.equal(report.sc081Target, '2029');
    assert.equal(report.warnDays, 15);
    assert.equal(report.failOn, 'medium');
    assert.equal(report.status, 'pass');
    assert.equal(report.findings.length, 0);
  });

  it('throws ConfigError on missing explicit config, invalid JSON, or invalid option values', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

    assert.throws(
      () => loadPolicy(dir, path.join(dir, 'does-not-exist.json')),
      ConfigError,
    );

    writeFiles(dir, { 'bad.json': '{not json' });
    assert.throws(() => loadPolicy(dir, 'bad.json'), ConfigError);

    assert.throws(() => runScan({ targetPath: dir, failOn: 'bogus' }), ConfigError);
    assert.throws(() => runScan({ targetPath: dir, sc081Target: '2099' }), ConfigError);
    assert.throws(() => runScan({ targetPath: dir, warnDays: '-5' }), ConfigError);
  });

  it('shouldFailGate handles critical, high, medium, low, none, and strict thresholds accurately', () => {
    const counts = { total: 1, critical: 0, high: 0, medium: 1, low: 0 };
    assert.equal(shouldFailGate({ counts, failOn: 'high', strict: false }).failed, false);
    assert.equal(shouldFailGate({ counts, failOn: 'medium', strict: false }).failed, true);
    assert.equal(shouldFailGate({ counts, failOn: 'high', strict: true }).failed, true);
    assert.equal(shouldFailGate({ counts, failOn: 'none', strict: true }).failed, false);
    assert.equal(
      shouldFailGate({
        counts: { total: 1, critical: 0, high: 1, medium: 0, low: 0 },
        failOn: 'critical',
      }).failed,
      false,
    );
  });

  it('produces deterministic finding order and identical SHA-256 digest across runs', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 60 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() - 1 * DAY_MS),
    });
    writeFiles(dir, {
      'b.pem': cert.pem,
      'a.env': 'API_URL=http://plain.example.com\nNODE_TLS_REJECT_UNAUTHORIZED=0\n',
    });

    const r1 = runScan({ targetPath: dir, now: FIXED_NOW });
    const r2 = runScan({ targetPath: dir, now: FIXED_NOW });
    assert.equal(r1.reportDigestSha256, r2.reportDigestSha256);
    assert.deepEqual(r1.findings, r2.findings);
    // Critical findings come first
    assert.equal(r1.findings[0].severity, 'critical');
  });

  it('formatSarif generates valid SARIF 2.1.0 with all 14 rules and zero-egress metadata', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    writeFiles(dir, { 'app.js': 'https.get(u, { rejectUnauthorized: false });\n' });

    const report = runScan({ targetPath: dir, now: FIXED_NOW });
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].tool.driver.rules.length, RULE_CATALOG.length);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.piiCollected, false);
    assert.equal(sarif.runs[0].properties.reportDigestSha256, report.reportDigestSha256);
    assert.equal(sarif.runs[0].results.length, 1);
    assert.equal(sarif.runs[0].results[0].ruleId, 'TLS-009');
    assert.equal(sarif.runs[0].results[0].level, 'error');
  });

  it('formatJson embeds verifiable canonical SHA-256 integrity envelope', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    writeFiles(dir, { '.env': 'BACKEND=http://svc.example.com\n' });

    const report = runScan({ targetPath: dir, now: FIXED_NOW });
    const parsed = JSON.parse(formatJson(report));
    assert.equal(parsed.externalEgress, false);
    assert.equal(parsed.piiCollected, false);
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const copy = { ...parsed };
    delete copy.integrity;
    assert.equal(sha256Hex(canonicalStringify(copy)), parsed.integrity.sha256);
  });

  it('formatCsv outputs RFC 4180 CRLF rows with CWE-1236 formula neutralization', () => {
    const fakeReport = {
      findings: [
        {
          ruleId: 'TLS-011',
          category: 'transport',
          severity: 'high',
          file: 'dir/file.env',
          line: 3,
          evidence: '=SUM(A1:A2)',
          message: '+cmd|calc',
          remediation: '@use https',
        },
      ],
    };
    const csv = formatCsv(fakeReport);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.endsWith('\r\n'));
    assert.ok(csv.includes('"\'=SUM(A1:A2)"'));
    assert.ok(csv.includes('"\'+cmd|calc"'));
    assert.ok(csv.includes('"\'@use https"'));
  });

  it('formatMarkdown renders summary table, SHA-256 digest, and caps rows at 50', () => {
    const many = Array.from({ length: 55 }, (_, idx) => ({
      ruleId: 'TLS-011',
      severity: 'high',
      file: `f${idx}.env`,
      line: idx + 1,
      message: `Issue ${idx} | pipe`,
      remediation: 'Use HTTPS',
    }));
    const md = formatMarkdown({
      status: 'fail',
      failed: true,
      sc081Target: '2027',
      sc081Profile: { id: '2027', maxDays: 100, effectiveDate: '2027-03-15' },
      warnDays: 30,
      failOn: 'high',
      strict: false,
      filesScanned: 55,
      certsScanned: 0,
      readinessScore: 0,
      counts: { total: 55, critical: 0, high: 55, medium: 0, low: 0 },
      durationMs: 4,
      reportDigestSha256: 'abc123',
      findings: many,
    });
    assert.match(md, /SHA-256 Digest/);
    assert.match(md, /`abc123`/);
    assert.match(md, /Showing first 50 of 55 findings/);
    assert.match(md, /\\\| pipe/);
  });

  it('redacts private key bodies across JSON, SARIF, CSV, and Markdown reporters', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const secret = 'ULTRA_SECRET_DO_NOT_LEAK_XYZ123==';
    writeFiles(dir, {
      'leaked.pem': syntheticPrivateKeyText('EC PRIVATE', secret),
    });

    const report = runScan({ targetPath: dir, now: FIXED_NOW });
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].ruleId, 'TLS-006');
    for (const serialized of [
      formatJson(report),
      formatSarif(report),
      formatCsv(report),
      formatMarkdown(report),
    ]) {
      assert.ok(!serialized.includes(secret), 'secret leaked in reporter output');
      assert.ok(serialized.includes(REDACTED), 'expected [REDACTED] marker in reporter output');
    }
  });
});
