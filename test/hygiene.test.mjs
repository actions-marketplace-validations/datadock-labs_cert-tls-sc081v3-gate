import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function collectTextFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) collectTextFiles(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

describe('Package, Node24 Action, Shift-Left & Repository Hygiene', () => {
  it('package.json has zero dependencies, ESM type, MIT license, bin, exports, and Node >= 18', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.name, '@datadock-labs/cert-tls-sc081v3-gate');
    assert.equal(pkg.version, '1.0.0');
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.bin['cert-tls-gate'], './bin/cli.mjs');
    assert.equal(pkg.exports['.'], './src/index.js');
    assert.equal(pkg.engines.node, '>=18');
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
  });

  it('action.yml uses node24, description <= 125 chars, green shield branding, and all inputs/outputs', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.ok(yml.includes('name: "X.509 & TLS SC-081v3 Compliance Gate"'));
    assert.ok(yml.includes('using: "node24"'));
    assert.ok(yml.includes('main: "bin/action-entry.mjs"'));
    assert.ok(yml.includes('icon: shield'));
    assert.ok(yml.includes('color: green'));

    const descMatch = yml.match(/^description:\s*"([^"]+)"/m);
    assert.ok(descMatch, 'action.yml must have top-level description');
    assert.ok(
      descMatch[1].length <= 125,
      `action.yml description too long (${descMatch[1].length} > 125): ${descMatch[1]}`,
    );

    for (const input of [
      'path:',
      'warn-days:',
      'sc081-target:',
      'fail-on:',
      'strict:',
      'config:',
      'disable-rules:',
      'sarif-file:',
      'csv-file:',
      'json-file:',
      'write-summary:',
    ]) {
      assert.ok(yml.includes(input), `action.yml missing input ${input}`);
    }

    for (const output of [
      'status:',
      'errors:',
      'warnings:',
      'total:',
      'sarif-file:',
    ]) {
      assert.ok(yml.includes(output), `action.yml missing output ${output}`);
    }
  });

  it('.gitattributes enforces LF line endings and CI workflow tests Ubuntu/Windows Node 20/24', () => {
    const attrs = fs.readFileSync(path.join(REPO_ROOT, '.gitattributes'), 'utf8');
    assert.match(attrs, /eol=lf/);
    const ci = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
    assert.match(ci, /ubuntu-latest/);
    assert.match(ci, /windows-latest/);
    assert.match(ci, /20,\s*24/);
  });

  it('all repository files are UTF-8 without BOM and use LF line endings', () => {
    const files = collectTextFiles(REPO_ROOT);
    assert.ok(files.length >= 20);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const buf = fs.readFileSync(abs);
      assert.ok(
        !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
        `UTF-8 BOM found in ${rel}`,
      );
      const text = buf.toString('utf8');
      assert.ok(!text.includes('\r\n'), `CRLF line endings found in ${rel}`);
    }
  });

  it('src/ and bin/ contain zero outbound network imports, fetch(), or child_process calls', () => {
    const srcFiles = collectTextFiles(path.join(REPO_ROOT, 'src')).concat(
      collectTextFiles(path.join(REPO_ROOT, 'bin')),
    );
    for (const abs of srcFiles) {
      const rel = path.relative(REPO_ROOT, abs);
      const text = fs.readFileSync(abs, 'utf8');
      assert.ok(
        !/from\s+['"]node:(?:http|https|http2|net|tls|dns|dgram|child_process)['"]/.test(text),
        `Disallowed module import in ${rel}`,
      );
      assert.ok(!/\bfetch\s*\(/.test(text), `fetch() call found in ${rel}`);
    }
  });

  it('repository contains zero literal PEM private key headers (shift-left secret scan safe)', () => {
    const literalPattern = new RegExp(
      `${'-----' + 'BEGIN '}(?:RSA |EC |DSA |OPENSSH )?${'PRIVATE' + ' KEY-----'}`,
    );
    const files = collectTextFiles(REPO_ROOT);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const text = fs.readFileSync(abs, 'utf8');
      assert.ok(!literalPattern.test(text), `Literal private key header found in ${rel}`);
    }
    const selfScan = runScan({ targetPath: REPO_ROOT, failOn: 'none' });
    assert.equal(
      selfScan.findings.filter((f) => f.ruleId === 'TLS-006').length,
      0,
      'Self-scan must report zero TLS-006 findings',
    );
  });

  it('README.md links privacy policy and DataDock Suite (M7, M26, M44)', () => {
    const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
    assert.ok(readme.includes('https://datadock-labs.github.io/privacy/github-cert-tls-gate.html'));
    assert.ok(readme.includes('37715'));
    assert.ok(readme.includes('cert-tls-config-inspector'));
    assert.ok(readme.includes('cert-tls-sc081v3-gate'));
  });
});
