import { getExtension, lineNumberAt, normalizeSc081Target } from './utils.js';
import { RULE_MAP, SC081V3_PROFILES, createFinding } from './rules.js';

const MIN_HSTS_MAX_AGE = 31_536_000;

export const CONFIG_EXTENSIONS = new Set([
  '.yml',
  '.yaml',
  '.properties',
  '.conf',
  '.cfg',
  '.env',
  '.ini',
  '.toml',
  '.json',
  '.js',
  '.cjs',
  '.mjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.go',
  '.py',
  '.java',
  '.kt',
  '.cs',
  '.vb',
  '.xml',
  '.config',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.dockerfile',
  '.tf',
  '.tfvars',
  '.hcl',
  '.bicep',
  '.bicepparam',
  '.htaccess',
]);

export function isTlsConfigFile(filePath) {
  const base = String(filePath || '').split(/[\\/]/).pop().toLowerCase();
  if (
    base === '.env' ||
    base.startsWith('.env.') ||
    base.endsWith('.env') ||
    base === 'dockerfile' ||
    base.startsWith('dockerfile.') ||
    base === 'nginx.conf' ||
    base === 'httpd.conf' ||
    base === 'apache2.conf' ||
    base === 'haproxy.cfg' ||
    base === 'envoy.yaml' ||
    base === 'envoy.yml' ||
    base === 'web.config' ||
    base === 'app.config'
  ) {
    return true;
  }
  return CONFIG_EXTENSIONS.has(getExtension(base));
}

// TLS-007: Deprecated TLS/SSL protocols across nginx, Apache, Envoy, HAProxy, K8s, IIS, Bicep/ARM, Terraform, Java, Node, .NET
const LEGACY_TLS_RE =
  /(?<![A-Za-z0-9])(SSLv2|SSLv3|SSL2|SSL3|TLSv1(?:[._]0|[._]1)?|TLS1(?:[._]0|[._]1)|TLS\s*1\.[01])(?![.\d_A-Za-z])/gi;

const PROTOCOL_CONTEXT_RE =
  /(?:ssl_protocols|sslprotocol|tls_protocols|tls[_-]?(?:minimum|maximum)?[_-]?protocol[_-]?version|ssl[_-]?version|min[_-]?tls[_-]?version|minimum[_-]?tls[_-]?version|max[_-]?tls[_-]?version|enabledprotocols|minversion|maxversion|ssl-min-ver|force-tlsv1[01]|no-tls12|sslprotocols|tls\s*1\.[01]|ssl\s*[23]\.0|tlsv1|sslv[23])/i;

const DOTNET_OLD_PROTO_RE = /\bSslProtocols\.(Ssl2|Ssl3|Tls11|Tls)(?![A-Za-z0-9_])/g;
const IAC_MIN_TLS_RE = /["']?(?:minTlsVersion|min_tls_version|minimumTlsVersion|minimum_tls_version|ftpsState)["']?\s*[:=]\s*["']?(1\.0|1\.1|TLS1_0|TLS1_1|TLSv1\.0|TLSv1\.1|TLS_1_0|TLS_1_1|SSLv3)["']?/i;
const HAPROXY_FORCE_OLD_RE = /\b(force-tlsv10|force-tlsv11|no-tls12|ssl-min-ver\s+(?:SSLv3|TLSv1\.0|TLSv1\.1))\b/i;

// TLS-008: Weak cipher suites
const WEAK_CIPHER_RE =
  /(?<![A-Za-z0-9])([!-]?)(RC4|3DES|DES-CBC3|DES|MD5|EXPORT|EXP|aNULL|eNULL|NULL|ADH|AECDH|AES(?:128|256)-CBC\d*|AES(?:128|256)-SHA(?:1)?|CAMELLIA(?:128|256)-SHA|TLS_RSA_WITH_[A-Z0-9_]*CBC[A-Z0-9_]*)(?![A-Za-z0-9])/gi;
const CIPHER_CONTEXT_RE = /(?:cipher|ssl_ciphers|sslciphersuite|ciphersuites|ssl-default-bind-ciphers|cipher_suites)/i;

// TLS-009: Disabled TLS certificate verification
const VERIFY_DISABLED_PATTERNS = [
  {
    name: 'rejectUnauthorized: false',
    re: /["']?reject[_-]?unauthorized["']?\s*[:=]\s*["']?false["']?/i,
  },
  {
    name: 'NODE_TLS_REJECT_UNAUTHORIZED=0',
    re: /\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?/i,
  },
  {
    name: 'InsecureSkipVerify: true',
    re: /["']?(?:insecure[_-]?skip[_-]?(?:tls[_-]?)?verify|skip[_-]?(?:tls|ssl)[_-]?verify|disable[_-]?(?:ssl|tls)[_-]?verification)["']?\s*[:=]\s*["']?(?:true|yes|1)["']?/i,
  },
  {
    name: 'verify=False',
    re: /(?<![A-Za-z0-9_-])verify\s*[:=]\s*["']?false["']?(?![A-Za-z0-9_])/i,
  },
  {
    name: 'check_hostname=False',
    re: /\bcheck_hostname\s*[:=]\s*["']?false["']?/i,
  },
  {
    name: 'ServerCertificateCustomValidationCallback',
    re: /\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|DangerousAcceptAnyServerCertificateValidator)\b/,
  },
  {
    name: 'TrustAllX509TrustManager',
    re: /\b(?:TrustAll(?:X509)?TrustManager|AllowAllHostnameVerifier|NoopHostnameVerifier)\b/,
  },
  {
    name: 'ssl_verify off',
    re: /\b(?:proxy_)?ssl_verify\s+off\b/i,
  },
  {
    name: 'ssl_verify: false',
    re: /(?<![A-Za-z0-9_-])(?:ssl|tls)[_-]verify["']?\s*[:=]\s*["']?(?:false|off|0)["']?/i,
  },
  {
    name: 'curl -k / --insecure',
    re: /\bcurl\b[^#\n]*(?:\s--insecure\b|\s-[a-zA-Z]*k[a-zA-Z]*(?=\s|$))/,
  },
];

// TLS-011: Plaintext http:// and cloud HTTPS-only disabled
const HTTP_URL_RE = /\bhttp:\/\/([^\s"'`,;)>]+)/gi;
const CLOUD_HTTPS_ONLY_FALSE_RE =
  /["']?(httpsOnly|https_only|supportsHttpsTrafficOnly|enable_https_traffic_only|https_traffic_only_enabled)["']?\s*[:=]\s*["']?false["']?/i;

const EXEMPT_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
  '0.0.0.0',
  'host.docker.internal',
  'www.w3.org',
  'w3.org',
  'schemas.xmlsoap.org',
  'schemas.microsoft.com',
  'schema.org',
  'purl.org',
  'maven.apache.org',
  'java.sun.com',
  'xmlns.jcp.org',
  'jakarta.ee',
  'opensource.org',
  'www.springframework.org',
  'springframework.org',
  'www.apache.org',
  'apache.org',
  'json.schemastore.org',
  'raw.githubusercontent.com',
]);

// TLS-013: Weak DH params
const DH_WEAK_BITS_RE =
  /(?:openssl\s+dhparam\b[^\n]*\b(512|768|1024|1536)\b|dh[_-]?(?:key[_-]?size|param[_-]?bits|bits)\s*[:=]\s*["']?(512|768|1024|1536)\b|ssl_dhparam\s+[^\s;]*(?:512|768|1024|1536)[^\s;]*|DHParameters\s+[^\s;]*(?:512|768|1024|1536)[^\s;]*)/i;

// TLS-014: Azure Key Vault certificate policy
const KV_VALIDITY_MONTHS_RE = /["']?(validityInMonths|validity_in_months)["']?\s*[:=]\s*["']?(\d+)["']?/i;
const KV_AUTO_RENEW_FALSE_RE = /["']?(autoRenew|auto_renew)["']?\s*[:=]\s*["']?false["']?/i;
const KV_EMAIL_ONLY_ACTION_RE = /["']?(actionType|action_type)["']?\s*[:=]\s*["']?EmailContacts["']?/i;

function isCommentLine(trimmed, style) {
  if (trimmed.startsWith('#') || trimmed.startsWith('//')) return true;
  if (style === 'xml' && trimmed.startsWith('<!--')) return true;
  if (style !== 'conf' && trimmed.startsWith(';')) return true;
  if (trimmed.startsWith('/*') || trimmed.startsWith('*')) return true;
  return false;
}

function stripInlineComment(rawLine, style) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawLine.length; i += 1) {
    const c = rawLine[i];
    if (c === "'" && !inDouble) inSingle = !inSingle;
    else if (c === '"' && !inSingle) inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (c === '#' && (i === 0 || /\s/.test(rawLine[i - 1]))) {
        return rawLine.slice(0, i);
      }
      if (style === 'conf' && c === ';') {
        return rawLine.slice(0, i);
      }
      if (c === '/' && rawLine[i + 1] === '/' && (i === 0 || /\s/.test(rawLine[i - 1]))) {
        // Preserve URL schemes like http:// or https://
        if (i === 0 || rawLine[i - 1] !== ':') {
          return rawLine.slice(0, i);
        }
      }
    }
  }
  return rawLine;
}

function extractHost(urlAfterScheme) {
  let authority = urlAfterScheme;
  for (const sep of ['/', '?', '#']) {
    const idx = authority.indexOf(sep);
    if (idx >= 0) authority = authority.slice(0, idx);
  }
  const at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.slice(at + 1);
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close > 0) return authority.slice(0, close + 1).toLowerCase();
  }
  while (authority.endsWith(']')) authority = authority.slice(0, -1);
  const colon = authority.indexOf(':');
  if (colon >= 0) authority = authority.slice(0, colon);
  return authority.trim().toLowerCase();
}

function isExemptHost(host) {
  if (!host) return true;
  if (EXEMPT_HOSTS.has(host)) return true;
  return (
    host.endsWith('.w3.org') ||
    host.endsWith('.xmlsoap.org') ||
    host.endsWith('.springframework.org') ||
    host.endsWith('.local') ||
    host === '${host}' ||
    host === '$host'
  );
}

export function parseDurationHours(raw) {
  const m = String(raw || '').trim().match(/^(\d+)h(?:(\d+)m)?(?:(\d+)s)?$/i);
  if (m) {
    return Number(m[1]) + (m[2] ? Number(m[2]) / 60 : 0) + (m[3] ? Number(m[3]) / 3600 : 0);
  }
  const days = String(raw || '').trim().match(/^(\d+)d$/i);
  if (days) return Number(days[1]) * 24;
  return null;
}

export function checkHstsValue(value) {
  const m = String(value || '').match(/max-age\s*=\s*(\d+)/i);
  if (!m) return { ok: false, reason: 'missing max-age directive' };
  const maxAge = Number(m[1]);
  if (maxAge < MIN_HSTS_MAX_AGE) {
    return { ok: false, maxAge, reason: `max-age=${maxAge} (< ${MIN_HSTS_MAX_AGE})` };
  }
  return { ok: true, maxAge };
}

function splitYamlDocuments(lines) {
  const docs = [];
  let startLine = 0;
  for (let i = 0; i <= lines.length; i += 1) {
    const isEnd = i === lines.length;
    const isSep = !isEnd && /^\s*---\s*$/.test(lines[i]);
    if (isEnd || isSep) {
      if (i > startLine) docs.push({ startLine, lines: lines.slice(startLine, i) });
      startLine = i + 1;
    }
  }
  return docs;
}

function inspectKubernetesYaml(filePath, lines, findings, sc081Target) {
  const profile = SC081V3_PROFILES[normalizeSc081Target(sc081Target)];
  const docs = splitYamlDocuments(lines);

  for (const doc of docs) {
    const docText = doc.lines.join('\n');
    let kind = '';
    let kindLine = doc.startLine + 1;
    let apiVersion = '';
    let specLine = -1;
    let specIndent = -1;
    let hasTls = false;
    let hasRenewBefore = false;
    let durationRaw = '';
    let durationLine = -1;
    let hasHstsHeader = false;
    let hstsLine = -1;
    let hstsValue = '';
    let hasHttp01 = false;
    let http01Line = -1;
    let hasHttp01Readiness = false;

    for (let j = 0; j < doc.lines.length; j += 1) {
      const raw = doc.lines[j];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const absLine = doc.startLine + j + 1;

      const apiMatch = trimmed.match(/^apiVersion\s*:\s*["']?([^"'#]+)["']?/i);
      if (apiMatch && !apiVersion) apiVersion = apiMatch[1].trim();

      const kindMatch = trimmed.match(/^kind\s*:\s*["']?([^"'#]+)["']?/i);
      if (kindMatch && !kind) {
        kind = kindMatch[1].trim();
        kindLine = absLine;
      }

      if (/Strict-Transport-Security/i.test(trimmed)) {
        hasHstsHeader = true;
        hstsLine = absLine;
        hstsValue = trimmed;
      } else if (/nginx\.ingress\.kubernetes\.io\/hsts\s*:\s*["']?true["']?/i.test(trimmed)) {
        hasHstsHeader = true;
        hstsLine = absLine;
        hstsValue = 'max-age=31536000';
      } else if (/nginx\.ingress\.kubernetes\.io\/hsts-max-age\s*:\s*["']?(\d+)["']?/i.test(trimmed)) {
        const hm = trimmed.match(/hsts-max-age\s*:\s*["']?(\d+)["']?/i);
        hasHstsHeader = true;
        hstsLine = absLine;
        hstsValue = `max-age=${hm[1]}`;
      }

      const specMatch = raw.match(/^(\s*)spec\s*:\s*(?:#.*)?$/);
      if (specMatch && specLine === -1) {
        specLine = absLine;
        specIndent = specMatch[1].length;
        continue;
      }

      if (specLine !== -1) {
        const curIndent = raw.match(/^(\s*)/)[1].length;
        if (curIndent <= specIndent) {
          specLine = -1;
        } else {
          if (/^\s*tls\s*:/.test(raw) && !/^\s*tls\s*:\s*\[\s*\]/.test(raw)) {
            hasTls = true;
          }
          if (/^\s*renewBefore\s*:/.test(raw)) {
            hasRenewBefore = true;
          }
          const durMatch = raw.match(/^\s*duration\s*:\s*["']?([^"'#\s]+)["']?/);
          if (durMatch) {
            durationRaw = durMatch[1];
            durationLine = absLine;
          }
          if (/^\s*(?:-\s+)?http01\s*:/.test(raw)) {
            hasHttp01 = true;
            http01Line = absLine;
          }
          if (/^\s*(?:-\s+)?(?:ingressClassName|class|ingress|gatewayHTTPRoute|parentRefs)\s*:/.test(raw)) {
            hasHttp01Readiness = true;
          }
        }
      }
    }

    // Ingress checks: TLS-011 (missing spec.tls) & TLS-010 (missing/weak HSTS)
    if (/^Ingress$/i.test(kind)) {
      if (!hasTls) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-011'), {
            file: filePath,
            line: kindLine,
            evidence: 'kind: Ingress without spec.tls',
            message: 'Kubernetes Ingress resource does not configure spec.tls for HTTPS termination.',
            metadata: { check: 'k8s-ingress-missing-tls' },
          }),
        );
      }
      if (!hasHstsHeader) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-010'), {
            file: filePath,
            line: kindLine,
            evidence: 'Ingress missing HSTS annotation/header',
            message: 'Kubernetes Ingress is missing HSTS (Strict-Transport-Security) configuration.',
            metadata: { check: 'k8s-ingress-missing-hsts' },
          }),
        );
      } else {
        const hstsCheck = checkHstsValue(hstsValue);
        if (!hstsCheck.ok) {
          findings.push(
            createFinding(RULE_MAP.get('TLS-010'), {
              file: filePath,
              line: hstsLine > 0 ? hstsLine : kindLine,
              evidence: hstsCheck.reason,
              message: `Kubernetes Ingress has weak HSTS configuration (${hstsCheck.reason}).`,
              metadata: { check: 'k8s-ingress-weak-hsts', maxAge: hstsCheck.maxAge },
            }),
          );
        }
      }
    }

    // cert-manager Certificate check: TLS-012
    const isCertManager = /cert-manager\.io/i.test(apiVersion) || /cert-manager/i.test(docText);
    if (isCertManager && /^Certificate$/i.test(kind)) {
      if (!hasRenewBefore) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-012'), {
            file: filePath,
            line: kindLine,
            severity: 'medium',
            evidence: 'kind: Certificate missing spec.renewBefore',
            message: 'Kubernetes cert-manager Certificate is missing spec.renewBefore for proactive rotation.',
            metadata: { check: 'cert-manager-missing-renewBefore' },
          }),
        );
      }
      if (durationRaw) {
        const hours = parseDurationHours(durationRaw);
        const maxAllowedHours = Math.min(2400, profile.maxHours);
        if (hours !== null && hours > maxAllowedHours) {
          findings.push(
            createFinding(RULE_MAP.get('TLS-012'), {
              file: filePath,
              line: durationLine > 0 ? durationLine : kindLine,
              severity: 'high',
              evidence: `duration=${durationRaw} (${Math.round(hours)}h > ${maxAllowedHours}h)`,
              message: `cert-manager Certificate duration '${durationRaw}' (${Math.round(hours)}h) exceeds SC-081v3 limit (${maxAllowedHours}h).`,
              metadata: { check: 'cert-manager-excessive-duration', duration: durationRaw, hours, maxAllowedHours },
            }),
          );
        }
      }
      if (/http01/i.test(docText) && !hasHttp01Readiness) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-012'), {
            file: filePath,
            line: http01Line > 0 ? http01Line : kindLine,
            severity: 'medium',
            evidence: 'http01 without ingress/gateway readiness',
            message: 'cert-manager HTTP-01 challenge lacks explicit ingressClassName/gatewayHTTPRoute automation readiness.',
            metadata: { check: 'cert-manager-http01-unready' },
          }),
        );
      }
    }

    // cert-manager Issuer / ClusterIssuer HTTP-01 readiness check: TLS-012
    if (isCertManager && /^(?:Cluster)?Issuer$/i.test(kind) && hasHttp01 && !hasHttp01Readiness) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-012'), {
          file: filePath,
          line: http01Line > 0 ? http01Line : kindLine,
          severity: 'medium',
          evidence: `${kind} http01 solver missing ingressClassName/gatewayHTTPRoute`,
          message: `cert-manager ${kind} HTTP-01 solver lacks explicit ingressClassName or gatewayHTTPRoute automation readiness.`,
          metadata: { check: 'cert-manager-issuer-http01-unready' },
        }),
      );
    }
  }
}

function inspectNginxBlocks(filePath, lines, findings) {
  let depth = 0;
  let serverStartLine = -1;
  let serverDepth = -1;
  let pendingServer = false;
  let isHttpsServer = false;
  let hasHsts = false;
  let hstsLine = -1;
  let hstsValue = '';
  let hasStapling = false;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const active = stripInlineComment(raw, 'conf');

    if (serverStartLine === -1 && /\bserver\s*\{/.test(active)) {
      serverStartLine = i + 1;
      serverDepth = depth + 1;
      isHttpsServer = false;
      hasHsts = false;
      hstsLine = -1;
      hstsValue = '';
      hasStapling = false;
    } else if (serverStartLine === -1 && /\bserver\s*$/.test(active.trim())) {
      pendingServer = true;
    } else if (pendingServer && active.includes('{')) {
      serverStartLine = i + 1;
      serverDepth = depth + 1;
      pendingServer = false;
      isHttpsServer = false;
      hasHsts = false;
      hstsLine = -1;
      hstsValue = '';
      hasStapling = false;
    }

    if (serverStartLine !== -1) {
      if (/\blisten\s+[^;]*\bssl\b/i.test(active) || /\bssl_certificate\s+/i.test(active)) {
        isHttpsServer = true;
      }
      if (/\badd_header\s+["']?Strict-Transport-Security["']?/i.test(active)) {
        hasHsts = true;
        hstsLine = i + 1;
        hstsValue = active;
      }
      if (/\bssl_stapling\s+on\b/i.test(active)) {
        hasStapling = true;
      }
    }

    for (let c = 0; c < active.length; c += 1) {
      const ch = active[c];
      if (ch === '{') {
        depth += 1;
      } else if (ch === '}') {
        if (serverStartLine !== -1 && depth === serverDepth) {
          if (isHttpsServer) {
            if (!hasHsts) {
              findings.push(
                createFinding(RULE_MAP.get('TLS-010'), {
                  file: filePath,
                  line: serverStartLine,
                  evidence: 'nginx HTTPS server block missing Strict-Transport-Security',
                  message: `Nginx HTTPS server block at line ${serverStartLine} is missing the Strict-Transport-Security (HSTS) header.`,
                  metadata: { check: 'nginx-missing-hsts' },
                }),
              );
            } else {
              const hstsCheck = checkHstsValue(hstsValue);
              if (!hstsCheck.ok) {
                findings.push(
                  createFinding(RULE_MAP.get('TLS-010'), {
                    file: filePath,
                    line: hstsLine,
                    evidence: hstsCheck.reason,
                    message: `Nginx HSTS header is weak (${hstsCheck.reason}).`,
                    metadata: { check: 'nginx-weak-hsts', maxAge: hstsCheck.maxAge },
                  }),
                );
              }
            }
            if (!hasStapling) {
              findings.push(
                createFinding(RULE_MAP.get('TLS-013'), {
                  file: filePath,
                  line: serverStartLine,
                  evidence: 'nginx HTTPS server block missing ssl_stapling on',
                  message: `Nginx HTTPS server block at line ${serverStartLine} does not enable OCSP stapling (ssl_stapling on).`,
                  metadata: { check: 'nginx-missing-ocsp-stapling' },
                }),
              );
            }
          }
          serverStartLine = -1;
          serverDepth = -1;
          isHttpsServer = false;
          hasHsts = false;
          hasStapling = false;
        }
        depth = Math.max(0, depth - 1);
      }
    }
  }
}

function inspectApacheBlocks(filePath, text, findings) {
  const vhostRe = /<VirtualHost\s+([^>]+)>([\s\S]*?)<\/VirtualHost>/gi;
  let m;
  while ((m = vhostRe.exec(text)) !== null) {
    const startLine = lineNumberAt(text, m.index);
    const body = m[2];
    const isSsl = /:443\b/.test(m[1]) || /\bSSLEngine\s+on\b/i.test(body);
    if (!isSsl) continue;

    if (!/Strict-Transport-Security/i.test(body)) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-010'), {
          file: filePath,
          line: startLine,
          evidence: 'Apache SSL VirtualHost missing Strict-Transport-Security',
          message: `Apache SSL VirtualHost at line ${startLine} is missing the Strict-Transport-Security (HSTS) header.`,
          metadata: { check: 'apache-missing-hsts' },
        }),
      );
    } else {
      const hm = body.match(/Strict-Transport-Security[^\r\n]*/i);
      const hstsCheck = checkHstsValue(hm ? hm[0] : '');
      if (!hstsCheck.ok) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-010'), {
            file: filePath,
            line: startLine,
            evidence: hstsCheck.reason,
            message: `Apache SSL VirtualHost HSTS header is weak (${hstsCheck.reason}).`,
            metadata: { check: 'apache-weak-hsts', maxAge: hstsCheck.maxAge },
          }),
        );
      }
    }

    if (!/\bSSLUseStapling\s+on\b/i.test(body)) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-013'), {
          file: filePath,
          line: startLine,
          evidence: 'Apache SSL VirtualHost missing SSLUseStapling on',
          message: `Apache SSL VirtualHost at line ${startLine} does not enable OCSP stapling (SSLUseStapling on).`,
          metadata: { check: 'apache-missing-ocsp-stapling' },
        }),
      );
    }
  }
}

function inspectIisWebConfig(filePath, text, findings) {
  if (/<system\.webServer\b/i.test(text)) {
    const hstsMatch = text.match(/name\s*=\s*["']Strict-Transport-Security["'][^>]*value\s*=\s*["']([^"']*)["']/i);
    if (!hstsMatch) {
      const line = lineNumberAt(text, text.search(/<system\.webServer\b/i));
      findings.push(
        createFinding(RULE_MAP.get('TLS-010'), {
          file: filePath,
          line,
          evidence: 'web.config missing Strict-Transport-Security custom header',
          message: 'IIS web.config is missing the Strict-Transport-Security (HSTS) header under system.webServer/httpProtocol/customHeaders.',
          metadata: { check: 'iis-missing-hsts' },
        }),
      );
    } else {
      const hstsCheck = checkHstsValue(hstsMatch[1]);
      if (!hstsCheck.ok) {
        const line = lineNumberAt(text, hstsMatch.index);
        findings.push(
          createFinding(RULE_MAP.get('TLS-010'), {
            file: filePath,
            line,
            evidence: hstsCheck.reason,
            message: `IIS web.config HSTS header is weak (${hstsCheck.reason}).`,
            metadata: { check: 'iis-weak-hsts', maxAge: hstsCheck.maxAge },
          }),
        );
      }
    }
  }

  const sslProtoRe = /sslProtocols\s*=\s*["']([^"']+)["']/gi;
  let spm;
  while ((spm = sslProtoRe.exec(text)) !== null) {
    const tokens = spm[1].split(/[,\s]+/).filter(Boolean);
    const bad = tokens.filter((t) => /^(?:ssl2|ssl3|tls|tls10|tls11|tls1_0|tls1_1)$/i.test(t));
    if (bad.length > 0) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-007'), {
          file: filePath,
          line: lineNumberAt(text, spm.index),
          evidence: bad.join(', '),
          message: `IIS web.config enables deprecated TLS/SSL protocol(s): ${bad.join(', ')}.`,
          metadata: { protocols: bad, check: 'iis-sslProtocols' },
        }),
      );
    }
  }
}

function inspectKeyVaultCertPolicies(filePath, text, findings) {
  const isKeyVaultOrCertPolicy =
    /(?:Microsoft\.KeyVault|azurerm_key_vault_certificate|keyVault|certificatePolicy|lifetimeActions|lifetime_action|validityInMonths|validity_in_months)/i.test(text);
  if (!isKeyVaultOrCertPolicy) return;

  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    const vm = trimmed.match(KV_VALIDITY_MONTHS_RE);
    if (vm) {
      const months = Number(vm[2]);
      if (months > 3) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-014'), {
            file: filePath,
            line: lineNum,
            severity: 'high',
            evidence: `${vm[1]}=${months} (> 3 months)`,
            message: `Azure Key Vault certificate policy sets ${vm[1]}=${months} (~${months * 30}d), failing CA/B Forum SC-081v3 100d readiness (max 3 months).`,
            metadata: { check: 'kv-validity-months', validityInMonths: months },
          }),
        );
      }
    }

    if (KV_AUTO_RENEW_FALSE_RE.test(trimmed)) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-014'), {
          file: filePath,
          line: lineNum,
          severity: 'medium',
          evidence: 'autoRenew disabled',
          message: 'Azure Key Vault certificate policy has automatic renewal disabled.',
          metadata: { check: 'kv-autorenew-disabled' },
        }),
      );
    }
  }

  const emailOnlyMatch = text.match(KV_EMAIL_ONLY_ACTION_RE);
  if (emailOnlyMatch && !/["']?(?:actionType|action_type)["']?\s*[:=]\s*["']?AutoRenew["']?/i.test(text)) {
    findings.push(
      createFinding(RULE_MAP.get('TLS-014'), {
        file: filePath,
        line: lineNumberAt(text, emailOnlyMatch.index),
        severity: 'medium',
        evidence: 'lifetimeAction=EmailContacts (AutoRenew missing)',
        message: 'Azure Key Vault certificate policy uses EmailContacts without AutoRenew lifetime action.',
        metadata: { check: 'kv-missing-autorenew-action' },
      }),
    );
  }
}

export function inspectTlsConfigContent(filePath, content, options = {}) {
  const findings = [];
  const text = String(content ?? '');
  if (!text) return findings;

  const lowerPath = String(filePath || '').toLowerCase();
  const baseName = lowerPath.split(/[\\/]/).pop();
  const isConf = lowerPath.endsWith('.conf') || lowerPath.endsWith('.cfg') || baseName === '.htaccess';
  const isXml = lowerPath.endsWith('.xml') || lowerPath.endsWith('.config');
  const isYaml = lowerPath.endsWith('.yml') || lowerPath.endsWith('.yaml');
  const isIacOrJson = lowerPath.endsWith('.bicep') || lowerPath.endsWith('.bicepparam') || lowerPath.endsWith('.tf') || lowerPath.endsWith('.tfvars') || lowerPath.endsWith('.hcl') || lowerPath.endsWith('.json');
  const style = isXml ? 'xml' : (isConf ? 'conf' : 'default');
  const sc081Target = options.sc081Target || '2026';
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || isCommentLine(trimmed, style)) continue;

    const codeLine = stripInlineComment(rawLine, style);
    const trimmedCode = codeLine.trim();
    if (!trimmedCode) continue;

    // TLS-007: Deprecated TLS/SSL protocol
    let reportedTls007 = false;
    const iacTlsMatch = trimmedCode.match(IAC_MIN_TLS_RE);
    if (iacTlsMatch) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-007'), {
          file: filePath,
          line: lineNum,
          evidence: iacTlsMatch[1],
          message: `Deprecated minimum TLS version configured: ${iacTlsMatch[1]}.`,
          metadata: { protocol: iacTlsMatch[1], check: 'iac-min-tls' },
        }),
      );
      reportedTls007 = true;
    }

    if (!reportedTls007) {
      const haMatch = trimmedCode.match(HAPROXY_FORCE_OLD_RE);
      if (haMatch) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-007'), {
            file: filePath,
            line: lineNum,
            evidence: haMatch[1],
            message: `Deprecated TLS protocol directive enabled in HAProxy: ${haMatch[1]}.`,
            metadata: { directive: haMatch[1], check: 'haproxy-min-tls' },
          }),
        );
        reportedTls007 = true;
      }
    }

    if (!reportedTls007) {
      DOTNET_OLD_PROTO_RE.lastIndex = 0;
      const dnMatches = new Set();
      let dm;
      while ((dm = DOTNET_OLD_PROTO_RE.exec(trimmedCode)) !== null) {
        dnMatches.add(`SslProtocols.${dm[1]}`);
      }
      if (dnMatches.size > 0) {
        const protos = Array.from(dnMatches).join(', ');
        findings.push(
          createFinding(RULE_MAP.get('TLS-007'), {
            file: filePath,
            line: lineNum,
            evidence: protos,
            message: `Deprecated .NET TLS/SSL protocol enabled: ${protos}.`,
            metadata: { protocols: Array.from(dnMatches), check: 'dotnet-sslprotocols' },
          }),
        );
        reportedTls007 = true;
      }
    }

    if (!reportedTls007 && PROTOCOL_CONTEXT_RE.test(trimmedCode)) {
      LEGACY_TLS_RE.lastIndex = 0;
      const matched = new Set();
      let m;
      while ((m = LEGACY_TLS_RE.exec(trimmedCode)) !== null) {
        matched.add(m[1]);
      }
      if (matched.size > 0) {
        const protos = Array.from(matched).join(', ');
        findings.push(
          createFinding(RULE_MAP.get('TLS-007'), {
            file: filePath,
            line: lineNum,
            evidence: protos,
            message: `Deprecated TLS/SSL protocol enabled: ${protos}.`,
            metadata: { protocols: Array.from(matched) },
          }),
        );
      }
    }

    // TLS-008: Weak cipher suites
    if (CIPHER_CONTEXT_RE.test(trimmedCode)) {
      WEAK_CIPHER_RE.lastIndex = 0;
      const weakCiphers = new Set();
      let m;
      while ((m = WEAK_CIPHER_RE.exec(trimmedCode)) !== null) {
        const prefix = m[1];
        if (prefix === '!' || prefix === '-') continue;
        weakCiphers.add(m[2].toUpperCase());
      }
      if (weakCiphers.size > 0) {
        const ciphers = Array.from(weakCiphers).join(', ');
        findings.push(
          createFinding(RULE_MAP.get('TLS-008'), {
            file: filePath,
            line: lineNum,
            evidence: ciphers,
            message: `Weak cipher suite token(s) enabled: ${ciphers}.`,
            metadata: { ciphers: Array.from(weakCiphers) },
          }),
        );
      }
    }

    // TLS-009: Disabled TLS certificate verification
    for (const check of VERIFY_DISABLED_PATTERNS) {
      if (check.re.test(trimmedCode)) {
        findings.push(
          createFinding(RULE_MAP.get('TLS-009'), {
            file: filePath,
            line: lineNum,
            evidence: check.name,
            message: `TLS certificate verification disabled (${check.name}).`,
            metadata: { pattern: check.name },
          }),
        );
        break;
      }
    }

    // TLS-011: Cloud httpsOnly: false / supportsHttpsTrafficOnly: false
    const httpsMatch = trimmedCode.match(CLOUD_HTTPS_ONLY_FALSE_RE);
    if (httpsMatch) {
      findings.push(
        createFinding(RULE_MAP.get('TLS-011'), {
          file: filePath,
          line: lineNum,
          evidence: `${httpsMatch[1]}=false`,
          message: `Cloud resource disables HTTPS-only enforcement (${httpsMatch[1]} is false).`,
          metadata: { check: 'cloud-https-only-false', property: httpsMatch[1] },
        }),
      );
    }

    // TLS-011: Plaintext non-localhost http:// endpoint
    if (!/xmlns[:=]|xsi:schemaLocation|<!DOCTYPE/i.test(trimmedCode)) {
      HTTP_URL_RE.lastIndex = 0;
      const reported = new Set();
      let urlMatch;
      while ((urlMatch = HTTP_URL_RE.exec(trimmedCode)) !== null) {
        const host = extractHost(urlMatch[1]);
        if (isExemptHost(host)) continue;
        const display = `http://${host}`;
        if (reported.has(display)) continue;
        reported.add(display);
        findings.push(
          createFinding(RULE_MAP.get('TLS-011'), {
            file: filePath,
            line: lineNum,
            evidence: display,
            message: `Plaintext non-localhost HTTP endpoint configured: ${display}.`,
            metadata: { check: 'plaintext-http', endpoint: display },
          }),
        );
      }
    }

    // TLS-013: Weak DH parameters (< 2048 bits)
    const dhMatch = trimmedCode.match(DH_WEAK_BITS_RE);
    if (dhMatch) {
      const bits = dhMatch[1] || dhMatch[2] || '<2048';
      findings.push(
        createFinding(RULE_MAP.get('TLS-013'), {
          file: filePath,
          line: lineNum,
          evidence: `weak DH params (${bits} bits < 2048)`,
          message: `Weak Diffie-Hellman parameter size detected (${bits} bits < 2048).`,
          metadata: { check: 'weak-dh-params', bits },
        }),
      );
    }
  }

  // Block-level inspections
  if (isYaml) {
    inspectKubernetesYaml(filePath, lines, findings, sc081Target);
  }
  if (isConf) {
    if (/\bserver\s*\{/.test(text) || /\bserver\s*\r?\n\s*\{/.test(text)) {
      inspectNginxBlocks(filePath, lines, findings);
    }
    if (/<VirtualHost\b/i.test(text)) {
      inspectApacheBlocks(filePath, text, findings);
    }
  }
  if (baseName === 'web.config' || (isXml && /<system\.webServer\b/i.test(text))) {
    inspectIisWebConfig(filePath, text, findings);
  }
  if (isIacOrJson || isYaml) {
    inspectKeyVaultCertPolicies(filePath, text, findings);
  }

  return findings;
}
