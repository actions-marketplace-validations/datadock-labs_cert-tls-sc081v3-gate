# Changelog

All notable changes to `@datadock-labs/cert-tls-sc081v3-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure Node.js ESM X.509 certificate inspector (`src/core/certInspector.js`) using built-in `node:crypto` `X509Certificate` and a pure-JS ASN.1 DER signature OID parser (zero `openssl` binary required).
- Deterministic 14-rule compliance catalog (`TLS-001`..`TLS-014`) covering expiry, **CA/B Forum Ballot SC-081v3** (`200d` / `100d` / `47d`), weak keys/signatures, SAN/wildcards/self-signed certs, mandatory `[REDACTED]` masking on committed private keys/keystores, deprecated TLS/SSL protocols, weak ciphers, disabled TLS verification, HSTS, plaintext HTTP / cloud HTTPS-only, Kubernetes Ingress & `cert-manager`, OCSP stapling / weak DH params, and Azure Key Vault certificate policies.
- Multi-format configuration scanner (`src/core/configInspector.js`) supporting `.pem`/`.crt`/`.cer`/`.der`, nginx, Apache, Envoy, HAProxy, Kubernetes YAML, Terraform, Bicep/ARM, IIS `web.config`, Java, Node, .NET, Python, Go, shell scripts, and `.env`.
- Deterministic reporters: SARIF 2.1.0 (`src/reporters/sarif.js`), RFC 4180 CRLF CSV with CWE-1236 formula neutralization (`src/reporters/csv.js`), canonical SHA-256 JSON integrity envelope (`src/reporters/json.js`), and GitHub Step Summary Markdown (`src/reporters/markdown.js`).
- GitHub Marketplace Action `node24` entry point (`bin/action-entry.mjs`, `action.yml`) with `INPUT_*` handling, `::error`/`::warning` annotations, `GITHUB_STEP_SUMMARY`, and `GITHUB_OUTPUT` (`status`, `errors`, `warnings`, `total`, `sarif-file`).
- Standalone CLI (`bin/cli.mjs`) supporting `scan` and `rules` commands with exit codes `0`/`1`/`2`.
- Cross-platform GitHub Actions CI matrix (`ubuntu-latest` & `windows-latest`, Node 20 & 24).
- Comprehensive `node --test` suite with dynamic in-memory/tempdir X.509 certificate generation, zero literal private key headers, E2E Action/CLI tests, and repository hygiene checks.
