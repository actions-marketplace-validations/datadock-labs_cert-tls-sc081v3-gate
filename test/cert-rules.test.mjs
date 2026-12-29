import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  REDACTED,
  evaluateX509Certificate,
  inspectCertificateOrKeyBuffer,
  inspectPemContent,
} from '../src/index.js';
import { createTestCertificate, syntheticPrivateKeyText } from './helpers/cert-factory.mjs';

const DAY_MS = 86_400_000;
const FIXED_NOW = new Date('2026-12-29T12:00:00Z');

describe('X.509 Certificate Rules (TLS-001..TLS-006)', () => {
  it('passes a compliant 45-day EC-P256 SHA-256 certificate with SAN across all SC-081v3 targets', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 5 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
      sanDns: ['api.example.com'],
    });
    for (const target of ['2026', '2027', '2029']) {
      const res = evaluateX509Certificate(cert.x509, {
        filePath: 'certs/api.pem',
        now: FIXED_NOW,
        warnDays: 30,
        sc081Target: target,
      });
      assert.equal(res.findings.length, 0, `expected 0 findings for target ${target}`);
      assert.equal(res.certificate.sc081Readiness['2026'].compliant, true);
      assert.equal(res.certificate.sc081Readiness['2027'].compliant, true);
      assert.equal(res.certificate.sc081Readiness['2029'].compliant, true);
    }
  });

  it('TLS-001 flags an expired certificate as critical', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 60 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() - 5 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, {
      filePath: 'certs/expired.crt',
      now: FIXED_NOW,
      warnDays: 30,
      sc081Target: '2026',
    });
    const f = res.findings.find((item) => item.ruleId === 'TLS-001');
    assert.ok(f);
    assert.equal(f.severity, 'critical');
    assert.ok(f.metadata.expiredDays >= 5);
  });

  it('TLS-002 flags certificate expiring within warnDays as medium', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 30 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 10 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, {
      filePath: 'certs/expiring.pem',
      now: FIXED_NOW,
      warnDays: 30,
      sc081Target: '2026',
    });
    assert.equal(res.findings.filter((item) => item.ruleId === 'TLS-001').length, 0);
    const f = res.findings.find((item) => item.ruleId === 'TLS-002');
    assert.ok(f);
    assert.equal(f.severity, 'medium');
  });

  it('TLS-002 honors custom warnDays threshold (no finding outside window)', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 5 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 25 * DAY_MS),
    });
    const res14 = evaluateX509Certificate(cert.x509, {
      filePath: 'certs/app.pem',
      now: FIXED_NOW,
      warnDays: 14,
      sc081Target: '2026',
    });
    assert.equal(res14.findings.length, 0);

    const res30 = evaluateX509Certificate(cert.x509, {
      filePath: 'certs/app.pem',
      now: FIXED_NOW,
      warnDays: 30,
      sc081Target: '2026',
    });
    assert.ok(res30.findings.some((item) => item.ruleId === 'TLS-002'));
  });

  it('TLS-003 flags 210d certificate under SC-081v3 target 2026 (200d)', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 10 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 200 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, {
      filePath: 'certs/long.pem',
      now: FIXED_NOW,
      sc081Target: '2026',
    });
    const f = res.findings.find((item) => item.ruleId === 'TLS-003');
    assert.ok(f);
    assert.equal(f.severity, 'high');
    assert.equal(f.metadata.sc081MaxDays, 200);
  });

  it('TLS-003 accepts 150d certificate for 2026 (200d) but flags it for 2027 (100d)', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 10 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 140 * DAY_MS),
    });
    const r2026 = evaluateX509Certificate(cert.x509, { now: FIXED_NOW, sc081Target: '2026' });
    assert.equal(r2026.findings.filter((i) => i.ruleId === 'TLS-003').length, 0);

    const r2027 = evaluateX509Certificate(cert.x509, { now: FIXED_NOW, sc081Target: '2027' });
    const f = r2027.findings.find((i) => i.ruleId === 'TLS-003');
    assert.ok(f);
    assert.equal(f.metadata.sc081MaxDays, 100);
  });

  it('TLS-003 accepts 60d certificate for 2027 (100d) but flags it for 2029 (47d)', () => {
    const cert = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 5 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 55 * DAY_MS),
    });
    const r2027 = evaluateX509Certificate(cert.x509, { now: FIXED_NOW, sc081Target: '2027' });
    assert.equal(r2027.findings.filter((i) => i.ruleId === 'TLS-003').length, 0);

    const r2029 = evaluateX509Certificate(cert.x509, { now: FIXED_NOW, sc081Target: '2029' });
    const f = r2029.findings.find((i) => i.ruleId === 'TLS-003');
    assert.ok(f);
    assert.equal(f.metadata.sc081MaxDays, 47);
  });

  it('TLS-004 flags RSA-1024 weak key', () => {
    const cert = createTestCertificate({
      keyType: 'rsa-1024',
      sigAlg: 'sha256',
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, { now: FIXED_NOW });
    const f = res.findings.find((i) => i.ruleId === 'TLS-004');
    assert.ok(f);
    assert.match(f.message, /RSA key \(1024 bits/);
  });

  it('TLS-004 flags EC P-224 weak curve', () => {
    const cert = createTestCertificate({
      keyType: 'ec-p224',
      sigAlg: 'sha256',
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, { now: FIXED_NOW });
    const f = res.findings.find((i) => i.ruleId === 'TLS-004');
    assert.ok(f);
    assert.match(f.message, /EC curve/);
  });

  it('TLS-004 flags SHA-1 signature on RSA-2048 certificate', () => {
    const cert = createTestCertificate({
      keyType: 'rsa-2048',
      sigAlg: 'sha1',
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, { now: FIXED_NOW });
    const f = res.findings.find((i) => i.ruleId === 'TLS-004');
    assert.ok(f);
    assert.match(f.message, /sha1WithRSAEncryption/);
  });

  it('TLS-004 flags SHA-1 signature on EC-P256 and MD5 signature on RSA-2048', () => {
    const ecSha1 = createTestCertificate({
      keyType: 'ec-p256',
      sigAlg: 'sha1',
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const rsaMd5 = createTestCertificate({
      keyType: 'rsa-2048',
      sigAlg: 'md5',
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    assert.match(
      evaluateX509Certificate(ecSha1.x509, { now: FIXED_NOW }).findings.find((i) => i.ruleId === 'TLS-004').message,
      /ecdsa-with-SHA1/,
    );
    assert.match(
      evaluateX509Certificate(rsaMd5.x509, { now: FIXED_NOW }).findings.find((i) => i.ruleId === 'TLS-004').message,
      /md5WithRSAEncryption/,
    );
  });

  it('TLS-005 flags missing SAN extension', () => {
    const cert = createTestCertificate({
      sanDns: [],
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const res = evaluateX509Certificate(cert.x509, { now: FIXED_NOW });
    const f = res.findings.find((i) => i.ruleId === 'TLS-005' && i.metadata.check === 'missing-san');
    assert.ok(f);
    assert.equal(f.severity, 'medium');
  });

  it('TLS-005 flags overly broad wildcard (*.com) but allows scoped wildcard (*.example.com)', () => {
    const broad = createTestCertificate({
      sanDns: ['*.com'],
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const scoped = createTestCertificate({
      sanDns: ['*.example.com'],
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    assert.ok(
      evaluateX509Certificate(broad.x509, { now: FIXED_NOW }).findings.some(
        (i) => i.ruleId === 'TLS-005' && i.metadata.check === 'broad-wildcard',
      ),
    );
    assert.equal(
      evaluateX509Certificate(scoped.x509, { now: FIXED_NOW }).findings.length,
      0,
    );
  });

  it('TLS-005 flags self-signed cert as medium in dev and high in production path', () => {
    const selfSigned = createTestCertificate({
      subjectCn: 'internal.local',
      issuerCn: 'internal.local',
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const devRes = evaluateX509Certificate(selfSigned.x509, {
      filePath: 'dev/local.pem',
      now: FIXED_NOW,
    });
    assert.equal(devRes.findings.find((i) => i.metadata.check === 'self-signed').severity, 'medium');

    const prodRes = evaluateX509Certificate(selfSigned.x509, {
      filePath: 'prod/ingress.pem',
      now: FIXED_NOW,
    });
    assert.equal(prodRes.findings.find((i) => i.metadata.check === 'self-signed').severity, 'high');
  });

  it('TLS-006 detects embedded PEM private key and ALWAYS masks body with [REDACTED]', () => {
    const secretBody = 'SENSITIVE_SYNTHETIC_KEY_MATERIAL_9876543210==';
    const pem = `# comment line\n${syntheticPrivateKeyText('RSA PRIVATE', secretBody)}`;
    const res = inspectPemContent('config/server.pem', pem, { now: FIXED_NOW });
    const f = res.findings.find((i) => i.ruleId === 'TLS-006');
    assert.ok(f);
    assert.equal(f.severity, 'critical');
    assert.equal(f.line, 2);
    assert.equal(f.evidence, REDACTED);
    assert.equal(f.metadata.body, REDACTED);
    assert.ok(!JSON.stringify(f).includes(secretBody));
  });

  it('TLS-006 detects standalone .key and keystore (.pfx/.p12/.jks/.keystore) artifacts', () => {
    for (const filePath of ['tls/app.key', 'tls/app.pfx', 'tls/app.p12', 'tls/trust.jks', 'tls/app.keystore']) {
      const res = inspectCertificateOrKeyBuffer(filePath, Buffer.from('opaque-binary-data'));
      assert.equal(res.findings.length, 1);
      assert.equal(res.findings[0].ruleId, 'TLS-006');
      assert.equal(res.findings[0].evidence, REDACTED);
    }
  });

  it('parses raw binary DER certificates and multi-certificate PEM bundles', () => {
    const expired = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 90 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() - 10 * DAY_MS),
    });
    const valid = createTestCertificate({
      notBefore: new Date(FIXED_NOW.getTime() - 2 * DAY_MS),
      notAfter: new Date(FIXED_NOW.getTime() + 40 * DAY_MS),
    });
    const derRes = inspectCertificateOrKeyBuffer('certs/leaf.cer', expired.der, { now: FIXED_NOW });
    assert.equal(derRes.certificates.length, 1);
    assert.ok(derRes.findings.some((i) => i.ruleId === 'TLS-001'));

    const bundleRes = inspectPemContent('certs/bundle.pem', `${valid.pem}\n${expired.pem}`, { now: FIXED_NOW });
    assert.equal(bundleRes.certificates.length, 2);
    assert.equal(bundleRes.findings.filter((i) => i.ruleId === 'TLS-001').length, 1);
  });

  it('reports malformed PEM certificate block cleanly without throwing', () => {
    const badPem = `${'-----' + 'BEGIN CERTIFICATE-----'}\nNOT_VALID_BASE64\n${'-----' + 'END CERTIFICATE-----'}\n`;
    const res = inspectPemContent('certs/broken.pem', badPem, { now: FIXED_NOW });
    assert.equal(res.certificates.length, 0);
    assert.ok(res.findings.some((i) => i.ruleId === 'TLS-005' && i.metadata.check === 'parse-error'));
  });
});
