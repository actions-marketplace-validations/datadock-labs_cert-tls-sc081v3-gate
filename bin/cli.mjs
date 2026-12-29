#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  ConfigError,
  RULE_CATALOG,
  SC081V3_PROFILES,
  TOOL_NAME,
  TOOL_VERSION,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  runScan,
} from '../src/index.js';

const USAGE = `${TOOL_NAME} v${TOOL_VERSION}

Usage:
  cert-tls-gate scan [dir|file] [options]
  cert-tls-gate rules [--json]

Options:
  --warn-days <n>       X.509 expiration warning window in days (default: 30)
  --sc081-target <yr>   CA/B Forum SC-081v3 phase: 2026 (200d) | 2027 (100d) | 2029 (47d)
  --fail-on <level>     critical | high | medium | low | error | warning | none (default: high)
  --strict              Fail on any finding including medium/low warnings
  --config <file>       Path to .datadock-policy.json config file
  --disable <r1,r2>     Comma-separated list of rule IDs to disable
  --sarif <file>        Write SARIF 2.1.0 report to file
  --csv <file>          Write RFC 4180 CSV report to file
  --json-file <file>    Write deterministic SHA-256 JSON report to file
  --json                Output deterministic SHA-256 JSON report to stdout
  --markdown            Output Markdown summary report to stdout
  -h, --help            Show help
  -v, --version         Show version

Exit codes:
  0  Compliance gate passed
  1  Policy violation exceeded failure threshold
  2  Usage, configuration, or runtime error
`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function readFlagValue(argv, index, flagName) {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('--')) {
    throw new UsageError(`Missing value for option '${flagName}'.`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    command: null,
    targetPath: null,
    warnDays: undefined,
    sc081Target: undefined,
    failOn: undefined,
    strict: undefined,
    configPath: '',
    disableRules: undefined,
    sarifFile: '',
    csvFile: '',
    jsonFile: '',
    format: 'text',
    help: false,
    version: false,
  };

  const positionals = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--markdown') {
      opts.format = 'markdown';
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--warn-days') {
      opts.warnDays = readFlagValue(argv, i, '--warn-days');
      i += 1;
    } else if (arg.startsWith('--warn-days=')) {
      opts.warnDays = arg.slice('--warn-days='.length);
    } else if (arg === '--sc081-target') {
      opts.sc081Target = readFlagValue(argv, i, '--sc081-target');
      i += 1;
    } else if (arg.startsWith('--sc081-target=')) {
      opts.sc081Target = arg.slice('--sc081-target='.length);
    } else if (arg === '--fail-on') {
      opts.failOn = readFlagValue(argv, i, '--fail-on');
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--config') {
      opts.configPath = readFlagValue(argv, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      opts.configPath = arg.slice('--config='.length);
    } else if (arg === '--disable') {
      opts.disableRules = readFlagValue(argv, i, '--disable');
      i += 1;
    } else if (arg.startsWith('--disable=')) {
      opts.disableRules = arg.slice('--disable='.length);
    } else if (arg === '--sarif') {
      opts.sarifFile = readFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (arg.startsWith('--sarif=')) {
      opts.sarifFile = arg.slice('--sarif='.length);
    } else if (arg === '--csv') {
      opts.csvFile = readFlagValue(argv, i, '--csv');
      i += 1;
    } else if (arg.startsWith('--csv=')) {
      opts.csvFile = arg.slice('--csv='.length);
    } else if (arg === '--json-file') {
      opts.jsonFile = readFlagValue(argv, i, '--json-file');
      i += 1;
    } else if (arg.startsWith('--json-file=')) {
      opts.jsonFile = arg.slice('--json-file='.length);
    } else if (arg.startsWith('-')) {
      throw new UsageError(`Unknown option: '${arg}'. Run with --help for usage.`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length > 0) {
    const first = positionals[0];
    if (first === 'scan' || first === 'rules') {
      opts.command = first;
      if (positionals[1] && !opts.targetPath) {
        opts.targetPath = positionals[1];
      }
      if (positionals.length > 2) {
        throw new UsageError(`Unexpected extra argument: '${positionals[2]}'.`);
      }
    } else {
      throw new UsageError(`Unknown command: '${first}'. Expected 'scan' or 'rules'.`);
    }
  }

  return opts;
}

function writeFileEnsuringDir(filePath, content) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

function formatTextReport(report) {
  const lines = [];
  const c = report.counts;
  lines.push(
    `X.509 & TLS SC-081v3 Gate ${report.status.toUpperCase()} | target=${report.sc081Target} (${report.sc081Profile.maxDays}d) | certs=${report.certsScanned} | total=${c.total} | critical=${c.critical} | high=${c.high} | medium=${c.medium} | low=${c.low} | score=${report.readinessScore}/100 | ${report.durationMs}ms`,
  );

  if (report.findings.length === 0) {
    lines.push('No X.509 or TLS compliance violations found.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  for (const f of report.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line} \u2014 ${f.message}`);
    if (f.remediation) {
      lines.push(`        fix: ${f.remediation}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    process.stdout.write(USAGE);
    process.exitCode = 0;
    return;
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exitCode = 0;
    return;
  }

  const command = opts.command || 'scan';

  if (command === 'rules') {
    const list = RULE_CATALOG.map((rule) => ({
      id: rule.id,
      title: rule.title,
      defaultSeverity: rule.defaultSeverity,
      category: rule.category,
      description: rule.description,
      remediation: rule.remediation,
    }));
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify({ sc081Profiles: SC081V3_PROFILES, rules: list }, null, 2)}\n`);
    } else {
      for (const r of list) {
        process.stdout.write(
          `${r.id} (${r.defaultSeverity}, ${r.category}) \u2014 ${r.title}\n  ${r.description}\n`,
        );
      }
    }
    process.exitCode = 0;
    return;
  }

  const targetPath = path.resolve(opts.targetPath || '.');
  const report = runScan({
    targetPath,
    warnDays: opts.warnDays,
    sc081Target: opts.sc081Target,
    failOn: opts.failOn,
    strict: opts.strict,
    configPath: opts.configPath,
    disableRules: opts.disableRules,
  });

  if (opts.sarifFile) {
    writeFileEnsuringDir(opts.sarifFile, formatSarif(report));
  }
  if (opts.csvFile) {
    writeFileEnsuringDir(opts.csvFile, formatCsv(report));
  }
  if (opts.jsonFile) {
    writeFileEnsuringDir(opts.jsonFile, formatJson(report));
  }

  if (opts.format === 'json') {
    process.stdout.write(formatJson(report));
  } else if (opts.format === 'markdown') {
    process.stdout.write(formatMarkdown(report));
  } else {
    process.stdout.write(formatTextReport(report));
  }

  process.exitCode = report.failed ? 1 : 0;
}

try {
  main();
} catch (err) {
  if (err instanceof UsageError || err instanceof ConfigError) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  } else {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 2;
  }
}
