# X.509 & TLS SC-081v3 Compliance Gate

Zero-dependency, zero-egress Node.js ESM CLI & GitHub Action (`node24`) that enforces **X.509 certificate hygiene**, **CA/B Forum Ballot SC-081v3** (`200d → 100d → 47d`) lifetime readiness, **TLS/Ingress/Server/IaC hardening**, Kubernetes **`cert-manager`**, and **Azure Key Vault certificate policies** before merge.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero external binaries** — no `openssl` required; uses built-in `node:crypto` `X509Certificate` + pure-JS ASN.1 DER OID parser
- **Zero network egress, zero telemetry, zero API keys** (`externalEgress: false`, `piiCollected: false`)
- **Secret-safe by design** — committed private keys and keystores are always masked as `[REDACTED]`
- **Deterministic outputs** — SARIF 2.1.0, GitHub Step Summary Markdown (with SHA-256 digest), SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## CA/B Forum Ballot SC-081v3 Schedule

| Phase | Effective Date | Max Validity | `sc081-target` |
| --- | --- | --- | --- |
| Phase 1 | 15 Mar 2026 | **200 days** (`4800h`) | `2026` |
| Phase 2 | 15 Mar 2027 | **100 days** (`2400h`) | `2027` |
| Phase 3 | 15 Mar 2029 | **47 days** (`1128h`) | `2029` |

## GitHub Action Usage (`node24`)

```yaml
name: X.509 & TLS SC-081v3 Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  tls-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/cert-tls-sc081v3-gate@v1
        with:
          path: "."
          warn-days: "30"
          sc081-target: "2027"
          fail-on: "high"
          sarif-file: "cert-tls-results.sarif"
          csv-file: "cert-tls-findings.csv"
          json-file: "cert-tls-report.json"
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "cert-tls-results.sarif"
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or file to scan relative to workspace root (or absolute path). |
| `warn-days` | `30` | Expiration warning threshold in days for X.509 certificates. |
| `sc081-target` | `2026` | CA/B Forum SC-081v3 phase: `2026` (200d), `2027` (100d), or `2029` (47d). |
| `fail-on` | `high` | Failure threshold: `critical`, `high` (`error`), `medium` (`warning`), `low`, or `none`. |
| `strict` | `false` | Fail on any finding including medium/low warnings (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `TLS-013,TLS-010`). |
| `sarif-file` | `""` | Optional output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Optional output path for RFC 4180 CSV report. |
| `json-file` | `""` | Optional output path for deterministic SHA-256 JSON report. |
| `write-summary` | `true` | Append Markdown summary table & SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | Gate status: `pass` or `fail`. |
| `errors` | Count of error-level (`critical` + `high`) findings. |
| `warnings` | Count of warning/note-level (`medium` + `low`) findings. |
| `total` | Total count of findings. |
| `sarif-file` | Relative path to generated SARIF 2.1.0 report, if written. |

## Rules (`TLS-001`..`TLS-014`)

| Rule ID | Severity | Category | Description |
| --- | --- | --- | --- |
| `TLS-001` | `critical` | certificate | Expired X.509 certificate (`validTo < now`). |
| `TLS-002` | `medium` | certificate | X.509 certificate expiring within `warn-days` (default `30d`). |
| `TLS-003` | `high` | sc081v3 | Certificate validity exceeds CA/B Forum SC-081v3 phase (`200d` / `100d` / `47d`). |
| `TLS-004` | `high` | certificate | Weak cryptographic signature (`SHA-1`/`MD5`/`MD4`/`MD2`) or key (`RSA`/`DSA < 2048`, `EC < 256`). |
| `TLS-005` | `medium` / `high` | certificate | Missing SAN, overly broad wildcard (`*`, `*.com`), or self-signed cert (`high` in production paths). |
| `TLS-006` | `critical` | secret | Unencrypted PEM private key or keystore (`.key`, `.jks`, `.p12`, `.pfx`, `.keystore`) committed in repo (always `[REDACTED]`). |
| `TLS-007` | `high` | protocol | Deprecated TLS/SSL protocol (`SSLv2`, `SSLv3`, `TLSv1.0`, `TLSv1.1`) across nginx, Apache, Envoy, HAProxy, K8s, IIS `web.config`, Bicep/ARM, Terraform, Java, Node, .NET. |
| `TLS-008` | `high` | cipher | Weak cipher suites (`RC4`, `3DES`, `DES`, `NULL`, `EXPORT`, `MD5`, `aNULL`, `eNULL`, `ADH`, weak `CBC`). |
| `TLS-009` | `critical` | verification | Disabled TLS certificate verification (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, `InsecureSkipVerify: true`, `ServerCertificateCustomValidationCallback`, `TrustAllX509TrustManager`, `curl -k`). |
| `TLS-010` | `medium` | hsts | Missing or weak `Strict-Transport-Security` header (`max-age < 31536000`). |
| `TLS-011` | `high` | transport | Plaintext non-localhost `http://` endpoint, Kubernetes Ingress missing `spec.tls`, or cloud `httpsOnly: false` / `supportsHttpsTrafficOnly: false`. |
| `TLS-012` | `high` / `medium` | sc081v3 | Kubernetes `cert-manager` `Certificate` missing `renewBefore`, excessive `duration`, or HTTP-01 solver lacking automation readiness. |
| `TLS-013` | `medium` | hardening | Missing OCSP stapling (`ssl_stapling` / `SSLUseStapling`) or weak DH parameters (`< 2048` bits). |
| `TLS-014` | `high` / `medium` | sc081v3 | Azure Key Vault certificate policy `validityInMonths > 3` or auto-renewal disabled / `EmailContacts`-only. |

## CLI Usage

```bash
# Scan current repository
cert-tls-gate scan .

# Enforce SC-081v3 2027 (100d) and emit SARIF, CSV, and SHA-256 JSON reports
cert-tls-gate scan . --sc081-target 2027 --warn-days 30 --fail-on high \
  --sarif results.sarif --csv findings.csv --json-file report.json

# Machine-readable JSON or Markdown to stdout
cert-tls-gate scan . --json
cert-tls-gate scan . --markdown

# List all 14 deterministic rules and SC-081v3 profiles
cert-tls-gate rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/configuration/runtime error.

## Configuration (`.datadock-policy.json`)

```json
{
  "warnDays": 30,
  "sc081Target": "2027",
  "failOn": "high",
  "strict": false,
  "disableRules": ["TLS-013"],
  "ignorePaths": ["test/fixtures/**"]
}
```

## DataDock Labs Certificate & TLS Suite

Run the same deterministic X.509 & CA/B Forum SC-081v3 checks across your IDE and CI/CD platforms:

- **JetBrains IDEs (M7):** [Cert & Config Inspector (#37715)](https://plugins.jetbrains.com/plugin/37715-cert--config-inspector)
- **VS Code & Open VSX (M26):** [Cert & TLS SC-081v3 Config Inspector (VS Code Marketplace)](https://marketplace.visualstudio.com/items?itemName=datadock-labs.cert-tls-config-inspector) · [Open VSX](https://open-vsx.org/extension/datadock-labs/cert-tls-config-inspector)
- **Azure DevOps Pipelines (M44):** [DataDock X.509 / TLS SC-081v3 Compliance Gate](https://marketplace.visualstudio.com/items?itemName=datadock-labs.cert-tls-sc081v3-gate)

## Privacy & Support

- Privacy Policy: <https://datadock-labs.github.io/privacy/github-cert-tls-gate.html>
- Support: <https://datadock-labs.github.io/support.html>
- Home: <https://datadock-labs.github.io/>

## License

MIT © 2026 DataDock Labs
