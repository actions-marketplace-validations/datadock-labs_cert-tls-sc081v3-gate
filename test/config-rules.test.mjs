import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  checkHstsValue,
  inspectTlsConfigContent,
  isTlsConfigFile,
  parseDurationHours,
} from '../src/index.js';

describe('TLS, Server, Kubernetes, IaC & Runtime Config Rules (TLS-007..TLS-014)', () => {
  it('recognizes all supported config file extensions and basenames', () => {
    for (const file of [
      'nginx.conf',
      'httpd.conf',
      'haproxy.cfg',
      'envoy.yaml',
      'web.config',
      'app.config',
      '.env',
      '.env.production',
      'Dockerfile',
      'main.tf',
      'infra.bicep',
      'k8s/ingress.yaml',
      'Program.cs',
      'client.js',
      'client.py',
      'client.go',
      'Security.java',
    ]) {
      assert.equal(isTlsConfigFile(file), true, `expected ${file} to be recognized`);
    }
    assert.equal(isTlsConfigFile('README.md'), false);
    assert.equal(isTlsConfigFile('logo.png'), false);
  });

  it('TLS-007 detects deprecated SSL/TLS protocols in nginx, HAProxy, and Envoy', () => {
    const nginx = 'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n';
    const fNginx = inspectTlsConfigContent('nginx.conf', nginx);
    assert.ok(fNginx.some((f) => f.ruleId === 'TLS-007' && /TLSv1/.test(f.message)));

    const haproxy = 'bind :443 ssl crt /etc/ssl/site.pem force-tlsv10\n';
    const fHa = inspectTlsConfigContent('haproxy.cfg', haproxy);
    assert.ok(fHa.some((f) => f.ruleId === 'TLS-007' && /force-tlsv10/.test(f.message)));

    const envoy = 'tls_minimum_protocol_version: TLSv1_1\n';
    const fEnvoy = inspectTlsConfigContent('envoy.yaml', envoy);
    assert.ok(fEnvoy.some((f) => f.ruleId === 'TLS-007'));
  });

  it('TLS-007 detects deprecated min TLS versions in Terraform, Bicep, and .NET', () => {
    const tf = 'resource "azurerm_storage_account" "s" {\n  min_tls_version = "TLS1_0"\n}\n';
    assert.ok(inspectTlsConfigContent('main.tf', tf).some((f) => f.ruleId === 'TLS-007'));

    const bicep = "properties: {\n  minimumTlsVersion: '1.1'\n}\n";
    assert.ok(inspectTlsConfigContent('main.bicep', bicep).some((f) => f.ruleId === 'TLS-007'));

    const cs = 'handler.SslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12;\n';
    assert.ok(inspectTlsConfigContent('Client.cs', cs).some((f) => f.ruleId === 'TLS-007'));
  });

  it('TLS-008 flags weak ciphers (RC4, 3DES, CBC) while ignoring negated tokens (!RC4)', () => {
    const weak = 'ssl_ciphers HIGH:RC4:3DES:AES128-SHA;\n';
    const findings = inspectTlsConfigContent('nginx.conf', weak);
    const f = findings.find((i) => i.ruleId === 'TLS-008');
    assert.ok(f);
    assert.match(f.evidence, /RC4/);
    assert.match(f.evidence, /3DES/);

    const strong = 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:!RC4:!3DES:!MD5;\n';
    const clean = inspectTlsConfigContent('nginx.conf', strong);
    assert.equal(clean.filter((i) => i.ruleId === 'TLS-008').length, 0);
  });

  it('TLS-009 catches disabled verification in Node.js, Python, Go, Java, .NET, nginx, and curl', () => {
    const samples = [
      ['app.js', 'const agent = new https.Agent({ rejectUnauthorized: false });'],
      ['.env', 'NODE_TLS_REJECT_UNAUTHORIZED=0'],
      ['client.py', 'requests.get("https://api.example.com", verify=False)'],
      ['ssl.py', 'ctx.check_hostname = False'],
      ['client.go', 'tlsConfig := &tls.Config{ InsecureSkipVerify: true }'],
      ['Trust.java', 'class Custom extends TrustAllX509TrustManager {}'],
      ['Http.cs', 'handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;'],
      ['nginx.conf', 'proxy_ssl_verify off;'],
      ['deploy.sh', 'curl -k https://api.example.com/health'],
      ['deploy.sh', 'curl --insecure https://api.example.com/health'],
    ];
    for (const [file, content] of samples) {
      const findings = inspectTlsConfigContent(file, content);
      assert.ok(
        findings.some((f) => f.ruleId === 'TLS-009' && f.severity === 'critical'),
        `expected TLS-009 for ${file}: ${content}`,
      );
    }
  });

  it('TLS-010 and TLS-013 flag missing HSTS and OCSP stapling in nginx HTTPS server block', () => {
    const nginx = `server {
  listen 443 ssl;
  ssl_certificate /etc/ssl/app.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
}
`;
    const findings = inspectTlsConfigContent('nginx.conf', nginx);
    assert.ok(findings.some((f) => f.ruleId === 'TLS-010' && f.metadata.check === 'nginx-missing-hsts'));
    assert.ok(findings.some((f) => f.ruleId === 'TLS-013' && f.metadata.check === 'nginx-missing-ocsp-stapling'));
  });

  it('passes a hardened nginx HTTPS server block with zero findings', () => {
    const nginx = `server {
  listen 443 ssl http2;
  ssl_certificate /etc/ssl/app.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:!RC4:!aNULL;
  ssl_stapling on;
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
}
`;
    const findings = inspectTlsConfigContent('nginx.conf', nginx);
    assert.equal(findings.length, 0);
  });

  it('TLS-010 and TLS-013 inspect Apache SSL VirtualHost blocks', () => {
    const apache = `<VirtualHost *:443>
  ServerName app.example.com
  SSLEngine on
  Header always set Strict-Transport-Security "max-age=86400"
</VirtualHost>
`;
    const findings = inspectTlsConfigContent('httpd.conf', apache);
    assert.ok(findings.some((f) => f.ruleId === 'TLS-010' && f.metadata.check === 'apache-weak-hsts'));
    assert.ok(findings.some((f) => f.ruleId === 'TLS-013' && f.metadata.check === 'apache-missing-ocsp-stapling'));
  });

  it('TLS-010 and TLS-007 inspect IIS web.config', () => {
    const webConfig = `<configuration>
  <system.webServer>
    <security sslProtocols="TLS11, TLS12" />
  </system.webServer>
</configuration>
`;
    const findings = inspectTlsConfigContent('web.config', webConfig);
    assert.ok(findings.some((f) => f.ruleId === 'TLS-010' && f.metadata.check === 'iis-missing-hsts'));
    assert.ok(findings.some((f) => f.ruleId === 'TLS-007' && f.metadata.check === 'iis-sslProtocols'));

    const weakHsts = `<configuration>
  <system.webServer>
    <httpProtocol>
      <customHeaders>
        <add name="Strict-Transport-Security" value="max-age=3600" />
      </customHeaders>
    </httpProtocol>
  </system.webServer>
</configuration>
`;
    assert.ok(
      inspectTlsConfigContent('web.config', weakHsts).some((f) => f.metadata.check === 'iis-weak-hsts'),
    );
  });

  it('TLS-011 flags plaintext http:// URLs but exempts localhost, 127.0.0.1, and XML namespaces', () => {
    const text = [
      'API_URL=http://api.example.com/v1',
      'LOCAL_URL=http://localhost:8080/health',
      'LOOPBACK=http://127.0.0.1:3000',
      'xmlns="http://www.w3.org/2001/XMLSchema-instance"',
    ].join('\n');
    const findings = inspectTlsConfigContent('.env', text);
    const httpFindings = findings.filter((f) => f.ruleId === 'TLS-011');
    assert.equal(httpFindings.length, 1);
    assert.equal(httpFindings[0].evidence, 'http://api.example.com');
  });

  it('TLS-011 flags cloud httpsOnly: false and supportsHttpsTrafficOnly: false', () => {
    const bicep = 'httpsOnly: false\nsupportsHttpsTrafficOnly: false\n';
    const findings = inspectTlsConfigContent('infra.bicep', bicep);
    assert.equal(findings.filter((f) => f.metadata.check === 'cloud-https-only-false').length, 2);
  });

  it('TLS-011 and TLS-010 flag Kubernetes Ingress missing spec.tls and HSTS', () => {
    const ingress = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
spec:
  rules:
    - host: app.example.com
`;
    const findings = inspectTlsConfigContent('k8s/ingress.yaml', ingress);
    assert.ok(findings.some((f) => f.ruleId === 'TLS-011' && f.metadata.check === 'k8s-ingress-missing-tls'));
    assert.ok(findings.some((f) => f.ruleId === 'TLS-010' && f.metadata.check === 'k8s-ingress-missing-hsts'));
  });

  it('passes compliant Kubernetes Ingress with spec.tls and strong HSTS annotation', () => {
    const ingress = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
  annotations:
    nginx.ingress.kubernetes.io/hsts: "true"
    nginx.ingress.kubernetes.io/hsts-max-age: "31536000"
spec:
  tls:
    - hosts:
        - app.example.com
      secretName: app-tls
`;
    const findings = inspectTlsConfigContent('k8s/ingress.yaml', ingress);
    assert.equal(findings.length, 0);
  });

  it('TLS-012 flags cert-manager Certificate missing renewBefore and excessive duration', () => {
    const yaml = `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-cert
spec:
  secretName: api-tls
  duration: 2880h
`;
    const findings = inspectTlsConfigContent('k8s/cert.yaml', yaml, { sc081Target: '2027' });
    assert.ok(findings.some((f) => f.ruleId === 'TLS-012' && f.metadata.check === 'cert-manager-missing-renewBefore'));
    assert.ok(findings.some((f) => f.ruleId === 'TLS-012' && f.metadata.check === 'cert-manager-excessive-duration'));
  });

  it('TLS-012 applies SC-081v3 2029 (1128h) limit to cert-manager Certificate duration', () => {
    const yaml = `apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: api-cert
spec:
  secretName: api-tls
  duration: 1440h
  renewBefore: 480h
`;
    assert.equal(inspectTlsConfigContent('k8s/cert.yaml', yaml, { sc081Target: '2027' }).length, 0);
    const f2029 = inspectTlsConfigContent('k8s/cert.yaml', yaml, { sc081Target: '2029' });
    assert.ok(f2029.some((f) => f.ruleId === 'TLS-012' && f.metadata.maxAllowedHours === 1128));
  });

  it('TLS-012 flags cert-manager ClusterIssuer HTTP-01 solver without readiness', () => {
    const yaml = `apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod
spec:
  acme:
    solvers:
      - http01:
          name: unconfigured
`;
    const findings = inspectTlsConfigContent('k8s/issuer.yaml', yaml);
    assert.ok(findings.some((f) => f.ruleId === 'TLS-012' && f.metadata.check === 'cert-manager-issuer-http01-unready'));
  });

  it('TLS-013 flags weak DH parameters (< 2048 bits) and allows 2048+', () => {
    assert.ok(
      inspectTlsConfigContent('setup.sh', 'openssl dhparam -out dh.pem 1024').some(
        (f) => f.ruleId === 'TLS-013' && f.metadata.check === 'weak-dh-params',
      ),
    );
    assert.equal(
      inspectTlsConfigContent('setup.sh', 'openssl dhparam -out dh.pem 2048').filter(
        (f) => f.ruleId === 'TLS-013',
      ).length,
      0,
    );
  });

  it('TLS-014 flags Key Vault validityInMonths > 3, autoRenew: false, and EmailContacts-only', () => {
    const bicep = `resource cert 'Microsoft.KeyVault/vaults/certificates@2023-07-01' = {
  properties: {
    certificatePolicy: {
      x509CertificateProperties: {
        validityInMonths: 12
      }
      lifetimeActions: [
        {
          action: {
            actionType: 'EmailContacts'
          }
        }
      ]
    }
  }
}
`;
    const findings = inspectTlsConfigContent('kv.bicep', bicep);
    assert.ok(findings.some((f) => f.ruleId === 'TLS-014' && f.metadata.check === 'kv-validity-months'));
    assert.ok(findings.some((f) => f.ruleId === 'TLS-014' && f.metadata.check === 'kv-missing-autorenew-action'));

    const tf = `resource "azurerm_key_vault_certificate" "c" {
  certificate_policy {
    x509_certificate_properties {
      validity_in_months = 6
      auto_renew = false
    }
  }
}
`;
    const tfFindings = inspectTlsConfigContent('kv.tf', tf);
    assert.ok(tfFindings.some((f) => f.metadata.check === 'kv-validity-months'));
    assert.ok(tfFindings.some((f) => f.metadata.check === 'kv-autorenew-disabled'));
  });

  it('ignores comment lines across config styles', () => {
    const text = [
      '# ssl_protocols SSLv3 TLSv1.0;',
      '// rejectUnauthorized: false',
      '/* http://legacy.example.com */',
    ].join('\n');
    assert.equal(inspectTlsConfigContent('app.js', text).length, 0);
  });

  it('exports checkHstsValue and parseDurationHours helpers', () => {
    assert.equal(checkHstsValue('max-age=31536000; includeSubDomains').ok, true);
    assert.equal(checkHstsValue('max-age=3600').ok, false);
    assert.equal(checkHstsValue('includeSubDomains').ok, false);
    assert.equal(parseDurationHours('2400h'), 2400);
    assert.equal(parseDurationHours('47d'), 1128);
    assert.equal(parseDurationHours('invalid'), null);
  });
});
