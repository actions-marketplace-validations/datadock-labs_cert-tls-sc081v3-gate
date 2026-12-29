# Operations Runbook (`OPS.md`)

## Architecture & Guarantees
- **Package:** `@datadock-labs/cert-tls-sc081v3-gate` (Node ESM, `>=18`, GitHub Action `runs: using: "node24"`).
- **Dependencies:** Zero runtime and zero dev dependencies (`dependencies: {}`, `devDependencies: {}`).
- **External Binaries:** None. Uses Node.js built-in `node:crypto` `X509Certificate` and a pure-JS ASN.1 DER OID parser.
- **Network / Data:** Zero outbound network egress (`externalEgress: false`), zero telemetry, zero API keys, zero PII collection (`piiCollected: false`).
- **Secret Safety:** Private key headers are constructed dynamically in detector code; all `TLS-006` evidence and metadata bodies are masked as `[REDACTED]`.
- **Privacy Policy:** <https://datadock-labs.github.io/privacy/github-cert-tls-gate.html>

## Verification
```bash
npm test
node bin/cli.mjs rules --json
node bin/cli.mjs scan . --fail-on none --markdown
```

## Release Checklist
1. Confirm `action.yml` specifies `using: "node24"`, `main: "bin/action-entry.mjs"`, and `description` is `<= 125` characters.
2. Confirm `package.json` has `dependencies: {}` and `devDependencies: {}`.
3. Confirm all files are UTF-8 (no BOM) with LF line endings and zero literal private key headers.
4. Confirm `npm test` passes 100% with zero failures on Node 20 and Node 24.
5. Tag release (`v1.0.0` and moving major tag `v1`) only after user/orchestrator approval.
