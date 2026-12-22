#!/usr/bin/env node
import fs from 'node:fs';
import {
  CHECKS,
  CLIENT_PROFILES,
  VERSION,
  auditConfigText,
  fixConfigText,
  formatReportMarkdown,
  formatReportText,
  previewFixConfigText,
  runSelfTest,
} from '../src/index.mjs';

const VALID_CLIENTS = new Set(Object.keys(CLIENT_PROFILES));
const VALID_FORMATS = new Set(['text', 'json', 'md', 'markdown']);
const VALID_FAIL_ON = new Set(['high', 'medium', 'low', 'none']);

function printHelp() {
  process.stdout.write(`mcp-client-config-doctor v${VERSION}
Diagnose and auto-fix Claude Desktop, Claude Code, Cursor, and Windsurf MCP configs.

Usage: mcp-client-config-doctor <file|- (stdin)> [options]

Options:
  --client <name>             auto | claude-desktop | claude-code | cursor | windsurf (default: auto)
  --fix                       Auto-repair trailing commas and redact hardcoded secrets to \${ENV_VAR}
  --fix-preview               Output repaired Streamable HTTP JSON to stdout without mutating source file
  --out <path>                Write repaired config to a separate path when using --fix
  --dry-run                   Preview --fix repairs without modifying files on disk
  --format <text|json|md>     Output format (default: text; accepts "markdown" alias)
  --json                      Alias for --format json
  --md, --markdown            Alias for --format md (PR-comment report with shields.io badge)
  --strict                    Treat any finding (including low dev notes) as FAIL (exit 1)
  --min-score <0-100>         Minimum passing score (default: 80)
  --fail-on <level>           Fail if finding >= high | medium | low | none (default: high)
  --max-servers <n>           Maximum recommended MCP servers (default: 10)
  --list-checks               Print all 9 check IDs and exit 0
  --self-test                 Run built-in self-test suite and exit 0
  --version                   Print version and exit 0
  -h, --help                  Show help message

Exit codes:
  0   Audit passed (PASS, or WARN without --strict / --fail-on trigger)
  1   Audit failed (score < min-score, severity gate triggered, or syntax error)
  2   Invalid CLI arguments, missing file, or unreadable input
`);
}

function failUsage(message) {
  process.stderr.write(`Error: ${message}\nRun with --help for usage.\n`);
  process.exit(2);
}

function requireValue(argv, index, flag) {
  if (index + 1 >= argv.length) {
    failUsage(`Missing value for ${flag}.`);
  }
  return argv[index + 1];
}

function parseArgs(argv) {
  const opts = {
    file: null,
    client: 'auto',
    fix: false,
    fixPreview: false,
    out: null,
    dryRun: false,
    format: 'text',
    strict: false,
    minScore: 80,
    failOn: 'high',
    maxServers: 10,
    listChecks: false,
    selfTest: false,
    version: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--version') {
      opts.version = true;
    } else if (arg === '--list-checks') {
      opts.listChecks = true;
    } else if (arg === '--self-test') {
      opts.selfTest = true;
    } else if (arg === '--fix') {
      opts.fix = true;
    } else if (arg === '--fix-preview') {
      opts.fixPreview = true;
    } else if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--md' || arg === '--markdown') {
      opts.format = 'md';
    } else if (arg === '--client') {
      opts.client = requireValue(argv, i, arg).toLowerCase();
      i += 1;
    } else if (arg.startsWith('--client=')) {
      opts.client = arg.slice('--client='.length).toLowerCase();
    } else if (arg === '--out') {
      opts.out = requireValue(argv, i, arg);
      i += 1;
    } else if (arg.startsWith('--out=')) {
      opts.out = arg.slice('--out='.length);
    } else if (arg === '--format') {
      opts.format = requireValue(argv, i, arg).toLowerCase();
      i += 1;
    } else if (arg.startsWith('--format=')) {
      opts.format = arg.slice('--format='.length).toLowerCase();
    } else if (arg === '--min-score') {
      opts.minScore = Number(requireValue(argv, i, arg));
      i += 1;
    } else if (arg.startsWith('--min-score=')) {
      opts.minScore = Number(arg.slice('--min-score='.length));
    } else if (arg === '--fail-on') {
      opts.failOn = requireValue(argv, i, arg).toLowerCase();
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length).toLowerCase();
    } else if (arg === '--max-servers') {
      opts.maxServers = Number(requireValue(argv, i, arg));
      i += 1;
    } else if (arg.startsWith('--max-servers=')) {
      opts.maxServers = Number(arg.slice('--max-servers='.length));
    } else if (arg === '-') {
      if (opts.file !== null) failUsage('Only one input file or "-" (stdin) may be provided.');
      opts.file = '-';
    } else if (arg.startsWith('-')) {
      failUsage(`Unknown option: ${arg}`);
    } else if (opts.file === null) {
      opts.file = arg;
    } else {
      failUsage(`Unexpected extra argument: ${arg}`);
    }
  }

  if (!VALID_CLIENTS.has(opts.client)) {
    failUsage(`Invalid --client "${opts.client}". Expected: ${[...VALID_CLIENTS].join(', ')}.`);
  }
  if (!VALID_FORMATS.has(opts.format)) {
    failUsage(`Invalid --format "${opts.format}". Expected: text, json, md.`);
  }
  if (opts.format === 'markdown') opts.format = 'md';

  if (!VALID_FAIL_ON.has(opts.failOn)) {
    failUsage(`Invalid --fail-on "${opts.failOn}". Expected: high, medium, low, none.`);
  }
  if (!Number.isFinite(opts.minScore) || opts.minScore < 0 || opts.minScore > 100) {
    failUsage('--min-score must be a number between 0 and 100.');
  }
  if (!Number.isFinite(opts.maxServers) || !Number.isInteger(opts.maxServers) || opts.maxServers < 1) {
    failUsage('--max-servers must be a positive integer.');
  }
  if (opts.fixPreview && opts.fix) {
    failUsage('--fix-preview cannot be combined with --fix.');
  }
  if (opts.fixPreview && opts.out) {
    failUsage('--fix-preview is non-mutating and cannot be combined with --out.');
  }
  if (opts.out && !opts.fix) {
    failUsage('--out can only be used together with --fix.');
  }

  return opts;
}

function readStdin() {
  return fs.readFileSync(0, 'utf8');
}

function emitReport(report, format) {
  if (format === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (format === 'md') {
    process.stdout.write(`${formatReportMarkdown(report)}\n`);
  } else {
    process.stdout.write(`${formatReportText(report)}\n`);
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }
  if (opts.listChecks) {
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(CHECKS, null, 2)}\n`);
    } else {
      for (const check of CHECKS) {
        const tag = check.fixable ? ' [fixable]' : '';
        process.stdout.write(`${check.id} (${check.defaultSeverity}${tag}) - ${check.title}\n`);
      }
    }
    process.exit(0);
  }
  if (opts.selfTest) {
    const result = runSelfTest();
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      for (const item of result.results) {
        process.stdout.write(`[${item.ok ? 'PASS' : 'FAIL'}] ${item.name}\n`);
      }
      process.stdout.write(`Self-test: ${result.passed}/${result.total} passed.\n`);
    }
    process.exit(result.ok ? 0 : 1);
  }

  if (!opts.file) {
    failUsage('Missing input file path (or "-" for stdin).');
  }

  let rawText;
  const sourceLabel = opts.file === '-' ? '<stdin>' : opts.file;

  try {
    if (opts.file === '-') {
      rawText = readStdin();
    } else {
      rawText = fs.readFileSync(opts.file, 'utf8');
    }
  } catch (err) {
    process.stderr.write(`Error: Unable to read "${sourceLabel}": ${err.message}\n`);
    process.exit(2);
  }

  const auditOptions = {
    source: sourceLabel,
    client: opts.client,
    minScore: opts.minScore,
    failOn: opts.failOn,
    strict: opts.strict,
    maxServers: opts.maxServers,
  };

  if (opts.fixPreview) {
    const preview = previewFixConfigText(rawText, auditOptions);
    if (!preview.ok) {
      process.stderr.write(`Error: Unable to build fix preview: ${preview.error.message}\n`);
      process.exit(1);
    }
    process.stdout.write(preview.text);
    process.exit(0);
  }

  if (opts.fix) {
    const fixResult = fixConfigText(rawText, auditOptions);
    if (!fixResult.ok) {
      const report = auditConfigText(rawText, auditOptions);
      report.fixed = false;
      report.fixesApplied = fixResult.fixesApplied;
      emitReport(report, opts.format);
      process.exit(1);
    }

    const report = fixResult.report;
    report.fixed = fixResult.changed;
    report.dryRun = opts.dryRun;
    report.fixesApplied = fixResult.fixesApplied;

    if (opts.file === '-' && !opts.out) {
      if (opts.format === 'json') {
        report.repairedText = fixResult.text;
        emitReport(report, 'json');
      } else {
        process.stdout.write(fixResult.text);
        if (fixResult.fixesApplied.length > 0) {
          process.stderr.write(`Applied ${fixResult.fixesApplied.length} fix(es). Post-fix score: ${report.score}/100 (${report.verdict}).\n`);
        }
      }
      process.exit(report.verdict === 'FAIL' ? 1 : 0);
    }

    const targetPath = opts.out || opts.file;
    report.outputFile = targetPath;
    if (!opts.dryRun && (fixResult.changed || opts.out)) {
      try {
        fs.writeFileSync(targetPath, fixResult.text, 'utf8');
      } catch (err) {
        process.stderr.write(`Error: Unable to write repaired config to "${targetPath}": ${err.message}\n`);
        process.exit(2);
      }
    }

    emitReport(report, opts.format);
    process.exit(report.verdict === 'FAIL' ? 1 : 0);
  }

  const report = auditConfigText(rawText, auditOptions);
  emitReport(report, opts.format);
  process.exit(report.verdict === 'FAIL' ? 1 : 0);
}

main();
