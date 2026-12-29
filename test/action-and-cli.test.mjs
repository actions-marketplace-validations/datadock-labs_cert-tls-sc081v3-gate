import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createTestCertificate,
  makeTempDir,
  syntheticPrivateKeyText,
  writeFiles,
} from './helpers/cert-factory.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const ACTION_ENTRY = path.join(REPO_ROOT, 'bin', 'action-entry.mjs');
const CLI_ENTRY = path.join(REPO_ROOT, 'bin', 'cli.mjs');

const DAY_MS = 86_400_000;

function runNode(script, args = [], extraEnv = {}) {
  return spawnSync(process.execPath, [script, ...args], {
    encoding: 'utf8',
    env: {
      ...process.env,
      ...extraEnv,
    },
  });
}

function parseOutputs(filePath) {
  const map = {};
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    const idx = line.indexOf('=');
    if (idx > 0) map[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return map;
}

describe('GitHub Action (node24) Entry Point E2E', () => {
  it('passes clean workspace, writes GITHUB_OUTPUT and GITHUB_STEP_SUMMARY, exits 0', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const cert = createTestCertificate({
      notBefore: new Date(Date.now() - 2 * DAY_MS),
      notAfter: new Date(Date.now() + 42 * DAY_MS),
    });
    const outFile = path.join(dir, 'gh_output.txt');
    const summaryFile = path.join(dir, 'gh_summary.md');
    writeFiles(dir, { 'certs/ok.pem': cert.pem });

    const res = runNode(ACTION_ENTRY, [], {
      GITHUB_WORKSPACE: dir,
      GITHUB_OUTPUT: outFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      INPUT_PATH: '.',
      'INPUT_SC081-TARGET': '2029',
      'INPUT_WARN-DAYS': '30',
      'INPUT_FAIL-ON': 'high',
      'INPUT_WRITE-SUMMARY': 'true',
      'INPUT_SARIF-FILE': 'reports/tls.sarif',
      'INPUT_CSV-FILE': 'reports/tls.csv',
      'INPUT_JSON-FILE': 'reports/tls.json',
    });

    assert.equal(res.status, 0, res.stdout + res.stderr);
    const outputs = parseOutputs(outFile);
    assert.equal(outputs.status, 'pass');
    assert.equal(outputs.errors, '0');
    assert.equal(outputs.warnings, '0');
    assert.equal(outputs.total, '0');
    assert.equal(outputs['sarif-file'], 'reports/tls.sarif');

    assert.ok(fs.existsSync(path.join(dir, 'reports', 'tls.sarif')));
    assert.ok(fs.existsSync(path.join(dir, 'reports', 'tls.csv')));
    assert.ok(fs.existsSync(path.join(dir, 'reports', 'tls.json')));

    const summary = fs.readFileSync(summaryFile, 'utf8');
    assert.match(summary, /PASS/);
    assert.match(summary, /SHA-256 Digest/);
  });

  it('fails on expired cert + leaked key, emits ::error annotations, redacts key, exits 1', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const secret = 'ACTION_SECRET_BODY_DO_NOT_LEAK_777==';
    const expired = createTestCertificate({
      notBefore: new Date(Date.now() - 80 * DAY_MS),
      notAfter: new Date(Date.now() - 5 * DAY_MS),
    });
    const outFile = path.join(dir, 'gh_output.txt');
    const summaryFile = path.join(dir, 'gh_summary.md');
    writeFiles(dir, {
      'certs/expired.pem': expired.pem,
      'certs/leaked.pem': syntheticPrivateKeyText('PRIVATE', secret),
    });

    const res = runNode(ACTION_ENTRY, [], {
      GITHUB_WORKSPACE: dir,
      GITHUB_OUTPUT: outFile,
      GITHUB_STEP_SUMMARY: summaryFile,
      INPUT_PATH: 'certs',
      'INPUT_SC081-TARGET': '2026',
      'INPUT_FAIL-ON': 'high',
    });

    assert.equal(res.status, 1);
    assert.match(res.stdout, /::error file=.*title=TLS-001::/);
    assert.match(res.stdout, /::error file=.*title=TLS-006::/);
    assert.ok(!res.stdout.includes(secret));
    assert.ok(res.stdout.includes('[REDACTED]'));

    const outputs = parseOutputs(outFile);
    assert.equal(outputs.status, 'fail');
    assert.ok(Number(outputs.errors) >= 2);
    assert.ok(Number(outputs.total) >= 2);
  });

  it('respects strict=true on medium warning, fail-on=none, disable-rules, and write-summary=false', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const summaryFile = path.join(dir, 'gh_summary.md');
    const expiring = createTestCertificate({
      notBefore: new Date(Date.now() - 2 * DAY_MS),
      notAfter: new Date(Date.now() + 10 * DAY_MS),
    });
    writeFiles(dir, { 'cert.pem': expiring.pem });

    const strictFail = runNode(ACTION_ENTRY, [], {
      GITHUB_WORKSPACE: dir,
      GITHUB_STEP_SUMMARY: summaryFile,
      INPUT_STRICT: 'true',
      'INPUT_FAIL-ON': 'high',
      'INPUT_WRITE-SUMMARY': 'false',
    });
    assert.equal(strictFail.status, 1);
    assert.match(strictFail.stdout, /::warning file=cert\.pem,line=1,title=TLS-002::/);
    assert.equal(fs.existsSync(summaryFile), false);

    const disabledPass = runNode(ACTION_ENTRY, [], {
      GITHUB_WORKSPACE: dir,
      INPUT_STRICT: 'true',
      'INPUT_DISABLE-RULES': 'TLS-002',
    });
    assert.equal(disabledPass.status, 0);

    const nonePass = runNode(ACTION_ENTRY, [], {
      GITHUB_WORKSPACE: dir,
      'INPUT_FAIL-ON': 'none',
    });
    assert.equal(nonePass.status, 0);
  });

  it('exits 2 with ::error on missing explicit config file', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const res = runNode(ACTION_ENTRY, [], {
      GITHUB_WORKSPACE: dir,
      INPUT_CONFIG: 'missing-policy.json',
    });
    assert.equal(res.status, 2);
    assert.match(res.stdout, /::error::X\.509 & TLS SC-081v3 Gate failed:/);
  });
});

describe('Standalone CLI E2E', () => {
  it('supports --help, --version, rules, and rules --json', () => {
    const help = runNode(CLI_ENTRY, ['--help']);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /cert-tls-gate scan/);

    const ver = runNode(CLI_ENTRY, ['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');

    const rulesText = runNode(CLI_ENTRY, ['rules']);
    assert.equal(rulesText.status, 0);
    assert.match(rulesText.stdout, /TLS-001/);
    assert.match(rulesText.stdout, /TLS-014/);

    const rulesJson = runNode(CLI_ENTRY, ['rules', '--json']);
    assert.equal(rulesJson.status, 0);
    const parsed = JSON.parse(rulesJson.stdout);
    assert.equal(parsed.rules.length, 14);
    assert.ok(parsed.sc081Profiles['2027']);
  });

  it('scans clean and failing repos and writes SARIF/CSV/JSON artifacts', (t) => {
    const dir = makeTempDir();
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const cert150 = createTestCertificate({
      notBefore: new Date(Date.now() - 5 * DAY_MS),
      notAfter: new Date(Date.now() + 145 * DAY_MS),
    });
    writeFiles(dir, { 'certs/svc.pem': cert150.pem });

    const pass2026 = runNode(CLI_ENTRY, ['scan', dir, '--sc081-target', '2026', '--json']);
    assert.equal(pass2026.status, 0);
    assert.equal(JSON.parse(pass2026.stdout).status, 'pass');

    const sarifOut = path.join(dir, 'out.sarif');
    const csvOut = path.join(dir, 'out.csv');
    const jsonOut = path.join(dir, 'out.json');
    const fail2027 = runNode(CLI_ENTRY, [
      'scan',
      dir,
      '--sc081-target',
      '2027',
      '--sarif',
      sarifOut,
      '--csv',
      csvOut,
      '--json-file',
      jsonOut,
      '--markdown',
    ]);
    assert.equal(fail2027.status, 1);
    assert.match(fail2027.stdout, /TLS-003/);
    assert.ok(fs.existsSync(sarifOut));
    assert.ok(fs.existsSync(csvOut));
    assert.ok(fs.existsSync(jsonOut));
  });

  it('exits 2 on unknown command or unknown option', () => {
    assert.equal(runNode(CLI_ENTRY, ['unknown-cmd']).status, 2);
    assert.equal(runNode(CLI_ENTRY, ['scan', '--bad-flag']).status, 2);
    assert.equal(runNode(CLI_ENTRY, ['scan', '--sc081-target']).status, 2);
  });
});
