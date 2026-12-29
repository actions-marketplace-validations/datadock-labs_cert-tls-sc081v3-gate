import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  escapeGitHubAnnotationProperty,
  escapeGitHubAnnotationValue,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  runScan,
  toPosixPath,
} from '../src/index.js';

function getInput(name, env = process.env) {
  const upper = name.toUpperCase();
  const underscored = upper.replace(/-/g, '_');
  const val = env[`INPUT_${upper}`] ?? env[`INPUT_${underscored}`] ?? '';
  return String(val).trim();
}

function parseBool(value, defaultValue = false) {
  if (value === '' || value === undefined || value === null) return defaultValue;
  const normalized = String(value).trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  return defaultValue;
}

function appendOutput(outputFile, outputs) {
  if (!outputFile) return;
  fs.mkdirSync(path.dirname(path.resolve(outputFile)), { recursive: true });
  const lines = [];
  for (const [key, rawValue] of Object.entries(outputs)) {
    const value = String(rawValue ?? '');
    if (value.includes('\n') || value.includes('\r')) {
      const delimiter = `EOF_${key.replace(/[^a-zA-Z0-9]/g, '_')}`;
      lines.push(`${key}<<${delimiter}`);
      lines.push(value);
      lines.push(delimiter);
    } else {
      lines.push(`${key}=${value}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function emitAnnotations(findings) {
  for (const f of findings) {
    const level = f.severity === 'critical' || f.severity === 'high' ? 'error' : 'warning';
    const file = escapeGitHubAnnotationProperty(f.file);
    const title = escapeGitHubAnnotationProperty(f.ruleId);
    const msg = escapeGitHubAnnotationValue(`[${f.ruleId}] (${f.severity}) ${f.message}`);
    const linePart = f.line > 0 ? `,line=${f.line}` : '';
    process.stdout.write(`::${level} file=${file}${linePart},title=${title}::${msg}\n`);
  }
}

function writeReportFile(workspace, fileInput, content) {
  const resolved = path.isAbsolute(fileInput)
    ? fileInput
    : path.resolve(workspace, fileInput);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

export function runAction(env = process.env, options = {}) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();
  const inputPath = getInput('path', env) || '.';
  const targetPath = path.isAbsolute(inputPath)
    ? inputPath
    : path.resolve(workspace, inputPath);

  const warnDays = getInput('warn-days', env);
  const sc081Target = getInput('sc081-target', env);
  const failOn = getInput('fail-on', env);
  const strictRaw = getInput('strict', env);
  const strict = strictRaw !== '' ? parseBool(strictRaw, false) : undefined;
  const configPath = getInput('config', env);
  const disableRules = getInput('disable-rules', env);
  const sarifFileInput = getInput('sarif-file', env);
  const csvFileInput = getInput('csv-file', env);
  const jsonFileInput = getInput('json-file', env);
  const writeSummary = parseBool(getInput('write-summary', env), true);

  const report = runScan({
    targetPath,
    workspaceRoot: workspace,
    warnDays: warnDays || undefined,
    sc081Target: sc081Target || undefined,
    failOn: failOn || undefined,
    strict,
    configPath,
    disableRules: disableRules || undefined,
    now: options.now,
  });

  let writtenSarifPath = '';
  if (sarifFileInput) {
    writtenSarifPath = writeReportFile(workspace, sarifFileInput, formatSarif(report));
  }
  if (csvFileInput) {
    writeReportFile(workspace, csvFileInput, formatCsv(report));
  }
  if (jsonFileInput) {
    writeReportFile(workspace, jsonFileInput, formatJson(report));
  }

  const markdown = formatMarkdown(report);
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    fs.mkdirSync(path.dirname(path.resolve(env.GITHUB_STEP_SUMMARY)), { recursive: true });
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, `${markdown}\n`, 'utf8');
  }

  const sarifOutputRel = writtenSarifPath
    ? toPosixPath(path.relative(workspace, writtenSarifPath))
    : '';

  appendOutput(env.GITHUB_OUTPUT, {
    status: report.status,
    errors: report.counts.errors,
    warnings: report.counts.warnings,
    total: report.counts.total,
    'sarif-file': sarifOutputRel,
  });

  emitAnnotations(report.findings);
  process.stdout.write(
    `X.509 & TLS SC-081v3 Gate ${report.status.toUpperCase()}: target=${report.sc081Target} (${report.sc081Profile.maxDays}d), certs=${report.certsScanned}, total=${report.counts.total}, errors=${report.counts.errors}, warnings=${report.counts.warnings}, score=${report.readinessScore}/100.\n`,
  );

  return report;
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  try {
    const report = runAction(process.env);
    process.exitCode = report.failed ? 1 : 0;
  } catch (err) {
    process.stdout.write(
      `::error::X.509 & TLS SC-081v3 Gate failed: ${escapeGitHubAnnotationValue(err.message)}\n`,
    );
    process.exitCode = 2;
  }
}
