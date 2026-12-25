import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ADVISORY_CHECKS,
  CHECKS,
  VERSION,
  auditConfig,
  auditConfigText,
  classifyBlockedSsrfHost,
  detectClient,
  fixConfigText,
  formatReportMarkdown,
  formatReportText,
  parseConfigText,
  previewFixConfigText,
  runSelfTest,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'mcp-client-config-doctor.mjs');
const EXAMPLES = path.join(ROOT, 'examples');

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    ...options,
  });
}

// Construct synthetic secret tokens at runtime via split fragments (zero literal secrets in source).
const SYNTHETIC_OPENAI = ['sk', 'demo', '00001111222233334444'].join('-');
const SYNTHETIC_GH = ['ghp', 'SyntheticTestToken0001'].join('_');
const SYNTHETIC_AWS = ['AK', 'IA', '0000TEST1111DEMO2222'].join('');
const SYNTHETIC_SLACK = ['xoxb', '00000', '11111', 'synthetic'].join('-');

test('exports 9 deterministic checks and version 1.0.0', () => {
  assert.equal(VERSION, '1.0.0');
  assert.equal(CHECKS.length, 9);
  const ids = CHECKS.map((c) => c.id);
  assert.deepEqual(ids, [
    'JSON_SYNTAX_OR_TRAILING_COMMA',
    'MISSING_MCPSERVERS_ROOT',
    'LEGACY_SSE_TRANSPORT',
    'NON_HTTPS_REMOTE_URL',
    'HARDCODED_STATIC_SECRET',
    'UNPINNED_NPX_STDIO',
    'MISSING_COMMAND_OR_URL',
    'WINDOWS_PATH_OR_WSL_TRAP',
    'SERVER_OVERLOAD',
  ]);
});

test('fixture clean-multi-client.json scores 100/100 PASS (9/9 checks)', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'clean-multi-client.json'), 'utf8');
  const report = auditConfigText(raw, { source: 'examples/clean-multi-client.json' });
  assert.equal(report.score, 100);
  assert.equal(report.verdict, 'PASS');
  assert.equal(report.checksPassed, 9);
  assert.equal(report.counts.total, 0);
});

test('fixture broken-claude-cursor.json returns FAIL and triggers structural checks', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'broken-claude-cursor.json'), 'utf8');
  const report = auditConfigText(raw, { source: 'examples/broken-claude-cursor.json' });
  assert.equal(report.verdict, 'FAIL');
  const hitIds = new Set(report.findings.map((f) => f.checkId));
  assert.ok(hitIds.has('JSON_SYNTAX_OR_TRAILING_COMMA'));
  assert.ok(hitIds.has('UNPINNED_NPX_STDIO'));
  assert.ok(hitIds.has('WINDOWS_PATH_OR_WSL_TRAP'));
  assert.ok(hitIds.has('MISSING_COMMAND_OR_URL'));
  assert.ok(hitIds.has('SERVER_OVERLOAD'));
});

test('fixture legacy-sse-and-secrets.json returns FAIL with SSE, HTTP, localhost note, and secrets', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'legacy-sse-and-secrets.json'), 'utf8');
  const report = auditConfigText(raw, { source: 'examples/legacy-sse-and-secrets.json' });
  assert.equal(report.verdict, 'FAIL');
  const hitIds = new Set(report.findings.map((f) => f.checkId));
  assert.ok(hitIds.has('LEGACY_SSE_TRANSPORT'));
  assert.ok(hitIds.has('NON_HTTPS_REMOTE_URL'));
  assert.ok(hitIds.has('HARDCODED_STATIC_SECRET'));
  assert.ok(report.findings.some((f) => f.checkId === 'NON_HTTPS_REMOTE_URL' && f.severity === 'low'));
  assert.ok(report.findings.some((f) => f.checkId === 'NON_HTTPS_REMOTE_URL' && f.severity === 'high'));
  const rendered = formatReportText(report);
  assert.ok(!rendered.includes('demo_query_secret_placeholder_abcdef'));
  assert.ok(!rendered.includes('demo_bearer_token_placeholder_987654'));
  assert.ok(!rendered.includes('demo_static_key_placeholder_123456'));
});

test('JSON_SYNTAX_OR_TRAILING_COMMA preserves commas inside string literals', () => {
  const raw = '{\n  "mcpServers": {\n    "ok": { "command": "node", "args": ["a,}", "b,]"], },\n  },\n}\n';
  const parsed = parseConfigText(raw);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.trailingCommas.length, 3);
  assert.deepEqual(parsed.data.mcpServers.ok.args, ['a,}', 'b,]']);
});

test('JSON_SYNTAX_OR_TRAILING_COMMA reports unrecoverable syntax errors cleanly', () => {
  const report = auditConfigText('{ "mcpServers": { "broken": } }');
  assert.equal(report.score, 0);
  assert.equal(report.verdict, 'FAIL');
  assert.equal(report.findings[0].checkId, 'JSON_SYNTAX_OR_TRAILING_COMMA');
  assert.equal(report.findings[0].fixable, false);
});

test('MISSING_MCPSERVERS_ROOT catches array root and top-level "servers" key', () => {
  const arrReport = auditConfigText('[]');
  assert.equal(arrReport.findings[0].checkId, 'MISSING_MCPSERVERS_ROOT');

  const wrongKeyReport = auditConfigText(JSON.stringify({ servers: { a: { command: 'node', args: ['a.js'] } } }));
  assert.equal(wrongKeyReport.findings[0].checkId, 'MISSING_MCPSERVERS_ROOT');
  assert.match(wrongKeyReport.findings[0].message, /"servers"/);
});

test('LEGACY_SSE_TRANSPORT flags type:sse, /sse URL, and mcp-remote /sse arg', () => {
  const report = auditConfig({
    mcpServers: {
      a: { type: 'sse', url: 'https://a.example.com/mcp' },
      b: { url: 'https://b.example.com/sse' },
      c: { command: 'npx', args: ['-y', 'mcp-remote@0.1.15', 'https://c.example.com/sse'] },
      clean: { type: 'http', url: 'https://d.example.com/mcp' },
    },
  });
  const sseFindings = report.findings.filter((f) => f.checkId === 'LEGACY_SSE_TRANSPORT');
  assert.equal(sseFindings.length, 3);
  assert.ok(sseFindings.every((f) => f.server !== 'clean'));
  assert.match(sseFindings[1].suggestion, /\/mcp/);
});

test('NON_HTTPS_REMOTE_URL flags public http/ws as high and localhost/127.0.0.1 as low', () => {
  const report = auditConfig({
    mcpServers: {
      pubHttp: { url: 'http://api.example.com/mcp' },
      pubWs: { url: 'ws://ws.example.com/mcp' },
      loop1: { url: 'http://localhost:8080/mcp' },
      loop2: { url: 'http://127.0.0.1:9000/mcp' },
      okHttps: { url: 'https://secure.example.com/mcp' },
    },
  });
  const hits = report.findings.filter((f) => f.checkId === 'NON_HTTPS_REMOTE_URL');
  assert.equal(hits.filter((f) => f.severity === 'high').length, 2);
  assert.equal(hits.filter((f) => f.severity === 'low').length, 2);
});

test('HARDCODED_STATIC_SECRET catches runtime-synthesized prefixes across env, headers, URL, and CLI args', () => {
  const report = auditConfig({
    mcpServers: {
      s1: {
        url: `https://api.example.com/mcp?token=${SYNTHETIC_GH}`,
        headers: {
          Authorization: `Bearer ${SYNTHETIC_OPENAI}`,
          'X-API-Key': SYNTHETIC_SLACK,
        },
        env: {
          AWS_ACCESS_KEY_ID: SYNTHETIC_AWS,
          OAUTH_TOKEN_URL: 'https://auth.example.com/oauth/token',
          SAFE_VAR: '${MY_REAL_SECRET}',
        },
      },
      s2: {
        command: 'node',
        args: ['server.js', `--api-key=${SYNTHETIC_OPENAI}`],
      },
    },
  });
  const secrets = report.findings.filter((f) => f.checkId === 'HARDCODED_STATIC_SECRET');
  assert.equal(secrets.length, 5);
  // Ensure masked output never leaks full synthetic secrets
  const rendered = formatReportText(report);
  assert.ok(!rendered.includes(SYNTHETIC_OPENAI));
  assert.ok(!rendered.includes(SYNTHETIC_GH));
  assert.ok(!rendered.includes(SYNTHETIC_AWS));
});

test('HARDCODED_STATIC_SECRET skips ${ENV_VAR} and ${env:VAR} placeholders', () => {
  const report = auditConfig({
    mcpServers: {
      safe: {
        type: 'http',
        url: 'https://api.example.com/mcp',
        headers: {
          Authorization: 'Bearer ${API_TOKEN}',
          'X-API-Key': '${env:CURSOR_API_KEY}',
        },
        env: {
          OPENAI_API_KEY: '$OPENAI_API_KEY',
          GITHUB_TOKEN: '<YOUR_GITHUB_TOKEN>',
        },
      },
    },
  });
  assert.equal(report.findings.filter((f) => f.checkId === 'HARDCODED_STATIC_SECRET').length, 0);
  assert.equal(report.score, 100);
});

test('UNPINNED_NPX_STDIO flags unpinned/@latest/range npx specs and passes exact semver', () => {
  const report = auditConfig({
    mcpServers: {
      bare: { command: 'npx', args: ['-y', '@scope/mcp-server'] },
      latest: { command: 'npx', args: ['-y', 'some-mcp@latest'] },
      caret: { command: 'npx', args: ['some-mcp@^1.2.3'] },
      pinnedScoped: { command: 'npx', args: ['-y', '@scope/mcp-server@1.4.2'] },
      pinnedUnscoped: { command: 'npx', args: ['some-mcp@2.0.0'] },
    },
  });
  const hits = report.findings.filter((f) => f.checkId === 'UNPINNED_NPX_STDIO');
  assert.equal(hits.length, 3);
  assert.ok(hits.every((f) => !f.server.startsWith('pinned')));
});

test('MISSING_COMMAND_OR_URL flags empty entry, args without command, invalid URL, and ambiguous combo', () => {
  const report = auditConfig({
    mcpServers: {
      empty: {},
      orphanArgs: { args: ['server.js'] },
      badUrl: { url: 'not-a-valid-url' },
      both: { command: 'node', args: ['a.js'], url: 'https://a.example.com/mcp' },
    },
  });
  const hits = report.findings.filter((f) => f.checkId === 'MISSING_COMMAND_OR_URL');
  assert.ok(hits.some((f) => f.server === 'empty'));
  assert.ok(hits.some((f) => f.server === 'orphanArgs'));
  assert.ok(hits.some((f) => f.server === 'badUrl'));
  assert.ok(hits.some((f) => f.server === 'both' && f.severity === 'medium'));
});

test('WINDOWS_PATH_OR_WSL_TRAP flags unescaped single backslashes, mixed slashes, and WSL mismatch', () => {
  // Raw unescaped backslash inside JSON string literal
  const rawUnescaped = '{\n  "mcpServers": {\n    "win": { "command": "C:\\Users\\demo\\node.exe", "args": ["index.js"] }\n  }\n}';
  const unescapedReport = auditConfigText(rawUnescaped);
  assert.ok(unescapedReport.findings.some((f) => f.checkId === 'WINDOWS_PATH_OR_WSL_TRAP'));

  const structuredReport = auditConfig({
    mcpServers: {
      mixed: { command: 'C:\\tools/node.exe', args: ['a.js'] },
      wslWin: { command: 'wsl.exe', args: ['node', 'C:\\repo\\srv.js'] },
      exeMnt: { command: 'node.exe', args: ['/mnt/c/repo/srv.js'] },
    },
  });
  const hits = structuredReport.findings.filter((f) => f.checkId === 'WINDOWS_PATH_OR_WSL_TRAP');
  assert.ok(hits.some((f) => f.server === 'mixed'));
  assert.ok(hits.some((f) => f.server === 'wslWin'));
  assert.ok(hits.some((f) => f.server === 'exeMnt'));
});

test('SERVER_OVERLOAD flags >10 servers (medium) and >15 servers (high)', () => {
  const mk = (n) => {
    const mcpServers = {};
    for (let i = 1; i <= n; i += 1) {
      mcpServers[`srv${i}`] = { url: `https://srv${i}.example.com/mcp` };
    }
    return { mcpServers };
  };
  assert.equal(auditConfig(mk(10)).findings.filter((f) => f.checkId === 'SERVER_OVERLOAD').length, 0);
  const med = auditConfig(mk(11)).findings.find((f) => f.checkId === 'SERVER_OVERLOAD');
  assert.equal(med.severity, 'medium');
  const high = auditConfig(mk(16)).findings.find((f) => f.checkId === 'SERVER_OVERLOAD');
  assert.equal(high.severity, 'high');
});

test('fixConfigText repairs trailing commas and redacts secrets across env, headers, URL, and args', () => {
  const raw = `{
  "mcpServers": {
    "demo": {
      "type": "http",
      "url": "https://api.example.com/mcp?api_key=${SYNTHETIC_GH}",
      "headers": {
        "Authorization": "Bearer ${SYNTHETIC_OPENAI}"
      },
      "env": {
        "OPENAI_API_KEY": "${SYNTHETIC_OPENAI}",
      },
      "args": ["--token=${SYNTHETIC_SLACK}"],
    },
  },
}`;
  const fixed = fixConfigText(raw);
  assert.equal(fixed.ok, true);
  assert.equal(fixed.changed, true);
  assert.ok(fixed.fixesApplied.length >= 4);
  assert.ok(!fixed.text.includes(SYNTHETIC_OPENAI));
  assert.ok(!fixed.text.includes(SYNTHETIC_GH));
  assert.ok(!fixed.text.includes(SYNTHETIC_SLACK));
  assert.ok(fixed.text.includes('${OPENAI_API_KEY}'));
  assert.equal(fixed.report.findings.filter((f) => f.checkId === 'JSON_SYNTAX_OR_TRAILING_COMMA').length, 0);
  assert.equal(fixed.report.findings.filter((f) => f.checkId === 'HARDCODED_STATIC_SECRET').length, 0);
  // Output must be valid strict JSON
  assert.doesNotThrow(() => JSON.parse(fixed.text));
});

test('detectClient detects Claude Desktop, Claude Code, Cursor, and Windsurf', () => {
  assert.equal(detectClient('/Users/a/Library/Application Support/Claude/claude_desktop_config.json'), 'claude-desktop');
  assert.equal(detectClient('/repo/.mcp.json'), 'claude-code');
  assert.equal(detectClient('/repo/.cursor/mcp.json'), 'cursor');
  assert.equal(detectClient('/Users/a/.codeium/windsurf/mcp_config.json'), 'windsurf');
  assert.equal(detectClient('custom.json', { mcpServers: { x: { serverUrl: 'https://x/mcp' } } }), 'windsurf');
  assert.equal(detectClient('custom.json', null, 'cursor'), 'cursor');
});

test('formatReportText and formatReportMarkdown render structured reports', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'legacy-sse-and-secrets.json'), 'utf8');
  const report = auditConfigText(raw, { source: 'examples/legacy-sse-and-secrets.json' });
  const textOut = formatReportText(report);
  const mdOut = formatReportMarkdown(report);
  assert.match(textOut, /mcp-client-config-doctor v1\.0\.0/);
  assert.match(textOut, /LEGACY_SSE_TRANSPORT/);
  assert.match(mdOut, /## MCP Client Config Doctor/);
  assert.match(mdOut, /\| Check \| Status \| Issues \| Auto-fix \|/);
  assert.match(mdOut, /\| `HARDCODED_STATIC_SECRET` \| FAIL \|/);
});

test('runSelfTest returns all checks passing', () => {
  const result = runSelfTest();
  assert.equal(result.ok, true);
  assert.equal(result.passed, result.total);
  assert.ok(result.total >= 10);
});

test('CLI exit code 0 on clean fixture and supports --format json and --format md', () => {
  const cleanFile = path.join(EXAMPLES, 'clean-multi-client.json');
  const resJson = runCli([cleanFile, '--format', 'json', '--client', 'claude-code']);
  assert.equal(resJson.status, 0);
  const data = JSON.parse(resJson.stdout);
  assert.equal(data.score, 100);
  assert.equal(data.verdict, 'PASS');
  assert.equal(data.client, 'claude-code');

  const resMd = runCli([cleanFile, '--format', 'md']);
  assert.equal(resMd.status, 0);
  assert.match(resMd.stdout, /100\/100 PASS/);
});

test('CLI exit code 1 on failing fixture and --strict turns localhost dev note into exit 1', () => {
  const failRes = runCli([path.join(EXAMPLES, 'broken-claude-cursor.json'), '--format', 'json']);
  assert.equal(failRes.status, 1);
  assert.equal(JSON.parse(failRes.stdout).verdict, 'FAIL');

  const localOnly = JSON.stringify({ mcpServers: { dev: { url: 'http://localhost:3000/mcp' } } });
  const warnRes = runCli(['-'], { input: localOnly });
  assert.equal(warnRes.status, 0);

  const strictRes = runCli(['-', '--strict'], { input: localOnly });
  assert.equal(strictRes.status, 1);
});

test('CLI exit code 2 on missing file, invalid flag, or missing argument', () => {
  assert.equal(runCli(['/nonexistent/path/mcp.json']).status, 2);
  assert.equal(runCli(['--unknown-flag']).status, 2);
  assert.equal(runCli([]).status, 2);
  assert.equal(runCli(['--client', 'invalid-client', '-']).status, 2);
});

test('CLI --fix repairs file in place, --dry-run leaves file untouched, and stdin --fix outputs JSON', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-test-'));
  try {
    const tmpFile = path.join(tmpDir, 'claude_desktop_config.json');
    const broken = `{\n  "mcpServers": {\n    "api": {\n      "type": "http",\n      "url": "https://api.example.com/mcp",\n      "headers": { "Authorization": "Bearer ${SYNTHETIC_OPENAI}" },\n    },\n  },\n}\n`;
    fs.writeFileSync(tmpFile, broken, 'utf8');

    // dry-run does not modify
    const dryRes = runCli([tmpFile, '--fix', '--dry-run', '--format', 'json']);
    assert.equal(dryRes.status, 0);
    assert.equal(fs.readFileSync(tmpFile, 'utf8'), broken);

    // real --fix updates file in place and yields 100 PASS
    const fixRes = runCli([tmpFile, '--fix', '--format', 'json']);
    assert.equal(fixRes.status, 0);
    const fixReport = JSON.parse(fixRes.stdout);
    assert.equal(fixReport.fixed, true);
    assert.equal(fixReport.score, 100);
    const repaired = fs.readFileSync(tmpFile, 'utf8');
    assert.ok(!repaired.includes(SYNTHETIC_OPENAI));
    assert.doesNotThrow(() => JSON.parse(repaired));

    // stdin --fix returns repaired config to stdout
    const stdinFix = runCli(['-', '--fix'], { input: broken });
    assert.equal(stdinFix.status, 0);
    assert.ok(!stdinFix.stdout.includes(SYNTHETIC_OPENAI));
    assert.doesNotThrow(() => JSON.parse(stdinFix.stdout));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('CLI --self-test, --list-checks, --version, and --help exit 0', () => {
  assert.equal(runCli(['--self-test']).status, 0);
  const checksOut = runCli(['--list-checks', '--format', 'json']);
  assert.equal(checksOut.status, 0);
  assert.equal(JSON.parse(checksOut.stdout).length, 9);
  assert.equal(runCli(['--version']).stdout.trim(), '1.0.0');
  assert.equal(runCli(['--help']).status, 0);
});

test('CLI binary is executable directly via shebang', () => {
  const out = execFileSync(BIN, ['--version'], { encoding: 'utf8' });
  assert.equal(out.trim(), '1.0.0');
});

test('formatReportMarkdown and CLI --markdown emit shields.io PASS/WARN/FAIL badge and check table', () => {
  const cleanFile = path.join(EXAMPLES, 'clean-multi-client.json');
  const passRes = runCli([cleanFile, '--markdown']);
  assert.equal(passRes.status, 0);
  assert.match(passRes.stdout, /img\.shields\.io\/badge\/MCP%20Config%20Doctor-100%2F100%20PASS-brightgreen/);
  assert.match(passRes.stdout, /\| Check \| Status \| Issues \| Auto-fix \|/);
  assert.match(passRes.stdout, /https:\/\/yibai2175-ai\.github\.io\/tools\/mcp-config-doctor\//);
  assert.match(passRes.stdout, /https:\/\/yibai2175-ai\.github\.io\/jp\/tools\/mcp-config-doctor\//);

  const localOnly = JSON.stringify({ mcpServers: { dev: { url: 'http://localhost:3000/mcp' } } });
  const warnRes = runCli(['-', '--markdown'], { input: localOnly });
  assert.equal(warnRes.status, 0);
  assert.match(warnRes.stdout, /img\.shields\.io\/badge\/MCP%20Config%20Doctor-\d+%2F100%20WARN-yellow/);
  assert.match(warnRes.stdout, /\| `NON_HTTPS_REMOTE_URL` \| FAIL \|/);

  const failFile = path.join(EXAMPLES, 'legacy-sse-and-secrets.json');
  const failRes = runCli([failFile, '--markdown']);
  assert.equal(failRes.status, 1);
  assert.match(failRes.stdout, /img\.shields\.io\/badge\/MCP%20Config%20Doctor-0%2F100%20FAIL-red/);
  assert.match(failRes.stdout, /\| `LEGACY_SSE_TRANSPORT` \| FAIL \|/);
  assert.match(failRes.stdout, /\| `HARDCODED_STATIC_SECRET` \| FAIL \|/);
});

test('previewFixConfigText migrates legacy SSE, redacts secrets, and repairs invalid fields', () => {
  const raw = `{
  "servers": {
    "legacy": {
      "transport": "sse",
      "url": "http://api.example.com/sse?api_key=${SYNTHETIC_GH}",
      "headers": { "Authorization": "Bearer ${SYNTHETIC_OPENAI}" },
      "command": "node",
      "args": ["ignored.js", 123],
      "env": "invalid-env",
    },
    "ws-remote": {
      "url": "ws://stream.example.com/sse",
      "headers": ["bad-header"],
    },
    "stdio-bridge": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.1.15", "http://bridge.example.com/sse"],
      "env": { "OPENAI_API_KEY": "${SYNTHETIC_OPENAI}" },
    },
    "bad-entry": "not-an-object",
  },
}`;
  const preview = previewFixConfigText(raw);
  assert.equal(preview.ok, true);
  assert.equal(preview.changed, true);
  assert.ok(!preview.text.includes(SYNTHETIC_GH));
  assert.ok(!preview.text.includes(SYNTHETIC_OPENAI));
  assert.ok(!preview.text.includes('%24%7B'), 'env placeholder must not be URL-encoded');

  const parsed = JSON.parse(preview.text);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed, 'servers'), false);
  assert.ok(parsed.mcpServers);
  assert.equal(parsed.mcpServers['bad-entry'], undefined);

  assert.equal(parsed.mcpServers.legacy.type, 'http');
  assert.equal(parsed.mcpServers.legacy.transport, undefined);
  assert.equal(parsed.mcpServers.legacy.url, 'https://api.example.com/mcp?api_key=${API_KEY}');
  assert.equal(parsed.mcpServers.legacy.headers.Authorization, 'Bearer ${LEGACY_AUTHORIZATION_TOKEN}');
  assert.equal(parsed.mcpServers.legacy.command, undefined);
  assert.equal(parsed.mcpServers.legacy.args, undefined);
  assert.equal(parsed.mcpServers.legacy.env, undefined);

  assert.equal(parsed.mcpServers['ws-remote'].type, 'http');
  assert.equal(parsed.mcpServers['ws-remote'].url, 'wss://stream.example.com/mcp');
  assert.equal(parsed.mcpServers['ws-remote'].headers, undefined);

  assert.equal(parsed.mcpServers['stdio-bridge'].args[2], 'https://bridge.example.com/mcp');
  assert.equal(parsed.mcpServers['stdio-bridge'].env.OPENAI_API_KEY, '${OPENAI_API_KEY}');

  assert.equal(preview.report.score, 100);
  assert.equal(preview.report.verdict, 'PASS');
});

test('CLI --fix-preview outputs repaired Streamable HTTP JSON without mutating source file (SHA-256 verified)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-doctor-preview-'));
  try {
    const fixtureSrc = fs.readFileSync(path.join(EXAMPLES, 'legacy-sse-and-secrets.json'), 'utf8');
    const tmpFile = path.join(tmpDir, 'legacy.json');
    fs.writeFileSync(tmpFile, fixtureSrc, 'utf8');

    const shaBefore = crypto.createHash('sha256').update(fs.readFileSync(tmpFile)).digest('hex');
    const res = runCli([tmpFile, '--fix-preview']);
    const shaAfter = crypto.createHash('sha256').update(fs.readFileSync(tmpFile)).digest('hex');

    assert.equal(res.status, 0);
    assert.equal(shaAfter, shaBefore, 'source file SHA-256 must not change under --fix-preview');

    const repaired = JSON.parse(res.stdout);
    assert.equal(repaired.mcpServers['legacy-remote'].type, 'http');
    assert.equal(repaired.mcpServers['legacy-remote'].url, 'https://api.example.com/mcp?api_key=${API_KEY}');
    assert.equal(repaired.mcpServers['legacy-remote'].headers.Authorization, 'Bearer ${LEGACY_REMOTE_AUTHORIZATION_TOKEN}');
    assert.equal(repaired.mcpServers['local-dev-mcp'].type, 'http');
    assert.equal(repaired.mcpServers['local-dev-mcp'].url, 'http://localhost:3333/mcp');
    assert.equal(repaired.mcpServers['stdio-with-static-secret'].env.OPENAI_API_KEY, '${OPENAI_API_KEY}');
    assert.ok(!res.stdout.includes('demo_query_secret_placeholder_abcdef'));
    assert.ok(!res.stdout.includes('demo_bearer_token_placeholder_987654'));
    assert.ok(!res.stdout.includes('demo_static_key_placeholder_123456'));

    const postAudit = auditConfigText(res.stdout);
    assert.equal(postAudit.counts.high, 0);
    assert.equal(postAudit.counts.medium, 0);
    assert.equal(postAudit.findings.filter((f) => f.checkId === 'LEGACY_SSE_TRANSPORT').length, 0);
    assert.equal(postAudit.findings.filter((f) => f.checkId === 'HARDCODED_STATIC_SECRET').length, 0);

    // Reject invalid flag combinations
    assert.equal(runCli([tmpFile, '--fix-preview', '--fix']).status, 2);
    assert.equal(runCli([tmpFile, '--fix-preview', '--out', path.join(tmpDir, 'out.json')]).status, 2);
    // Unrecoverable JSON syntax returns exit 1
    assert.equal(runCli(['-', '--fix-preview'], { input: '{ broken' }).status, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('exports ADVISORY_CHECKS with TRAILING_SLASH_REMOTE_URL, NON_LOOPBACK_HTTP_REMOTE_URL, and SSRF_PRIVATE_REMOTE_URL', () => {
  assert.deepEqual(
    ADVISORY_CHECKS.map((c) => c.id),
    ['TRAILING_SLASH_REMOTE_URL', 'NON_LOOPBACK_HTTP_REMOTE_URL', 'SSRF_PRIVATE_REMOTE_URL'],
  );
});

test('TRAILING_SLASH_REMOTE_URL warns across url, serverUrl, and endpoint and passes clean URLs', () => {
  const flagged = auditConfig({
    mcpServers: {
      byUrl: { url: 'https://api.example.com/mcp/' },
      byServerUrl: { serverUrl: 'https://windsurf.example.com/v1/mcp/?mode=read' },
      byEndpoint: { endpoint: 'https://agent.example.com/mcp/' },
      cleanPath: { url: 'https://clean.example.com/mcp' },
      bareOrigin: { url: 'https://origin.example.com/' },
    },
  });

  const hits = flagged.findings.filter((f) => f.checkId === 'TRAILING_SLASH_REMOTE_URL');
  assert.equal(hits.length, 3);
  assert.ok(hits.every((f) => f.severity === 'medium'));
  assert.ok(hits.every((f) => f.message.includes('307') && f.message.includes('26/36 = 72.2%')));
  assert.ok(hits.every((f) => !['cleanPath', 'bareOrigin'].includes(f.server)));
  assert.equal(
    hits.find((f) => f.server === 'byServerUrl')?.meta?.canonicalUrl,
    'https://windsurf.example.com/v1/mcp?mode=read',
  );

  const advisory = flagged.advisoryChecks.find((c) => c.id === 'TRAILING_SLASH_REMOTE_URL');
  assert.equal(advisory.status, 'WARN');
  assert.equal(advisory.count, 3);
  assert.ok(flagged.warnings.includes('TRAILING_SLASH_REMOTE_URL'));
  assert.equal(flagged.checksPassed, 9);
  assert.equal(flagged.checksTotal, 9);

  // Default CLI exit is 0 (WARN) and --fail-on medium exits 1
  const singleTrailing = JSON.stringify({ mcpServers: { s: { endpoint: 'https://api.example.com/mcp/' } } });
  const warnRes = runCli(['-', '--format', 'json'], { input: singleTrailing });
  assert.equal(warnRes.status, 0);
  const warnReport = JSON.parse(warnRes.stdout);
  assert.equal(warnReport.verdict, 'WARN');
  assert.equal(warnReport.score, 90);
  assert.ok(warnReport.warnings.includes('TRAILING_SLASH_REMOTE_URL'));

  const failRes = runCli(['-', '--fail-on', 'medium'], { input: singleTrailing });
  assert.equal(failRes.status, 1);

  // Clean config passes with empty warnings
  const clean = auditConfig({ mcpServers: { ok: { url: 'https://api.example.com/mcp' } } });
  assert.equal(clean.score, 100);
  assert.equal(clean.verdict, 'PASS');
  assert.deepEqual(clean.warnings, []);
  assert.equal(clean.advisoryChecks.find((c) => c.id === 'TRAILING_SLASH_REMOTE_URL').status, 'PASS');
});

test('NON_LOOPBACK_HTTP_REMOTE_URL flags remote http:// across url/serverUrl/endpoint and allows loopback hosts', () => {
  const report = auditConfig({
    mcpServers: {
      remoteUrl: { url: 'http://api.example.com/mcp' },
      remoteServerUrl: { serverUrl: 'http://windsurf.example.com/mcp' },
      remoteEndpoint: { endpoint: 'http://agent.example.com/mcp' },
      spoofLocal: { url: 'http://localhost.evil.example/mcp' },
      spoofLoop: { endpoint: 'http://127.0.0.1.evil.example/mcp' },
      httpsOk: { endpoint: 'https://secure.example.com/mcp' },
      loopLocalhost: { url: 'http://localhost:3000/mcp' },
      loopIpv4: { serverUrl: 'http://127.0.0.1:8080/mcp' },
      loopIpv6: { endpoint: 'http://[::1]:9000/mcp' },
    },
  });

  const httpAdvisory = report.advisoryChecks.find((c) => c.id === 'NON_LOOPBACK_HTTP_REMOTE_URL');
  assert.equal(httpAdvisory.status, 'FAIL');
  assert.equal(httpAdvisory.severity, 'high');
  assert.equal(httpAdvisory.count, 5);
  assert.equal(httpAdvisory.allowedLoopback.length, 3);
  assert.deepEqual(
    httpAdvisory.allowedLoopback.map((entry) => entry.server).sort(),
    ['loopIpv4', 'loopIpv6', 'loopLocalhost'],
  );
  assert.ok(report.warnings.includes('NON_LOOPBACK_HTTP_REMOTE_URL'));

  // No double-counting in core counts.high (each of the 5 remote http:// entries counted once via NON_HTTPS_REMOTE_URL)
  const coreHigh = report.findings.filter((f) => f.checkId === 'NON_HTTPS_REMOTE_URL' && f.severity === 'high');
  assert.equal(coreHigh.length, 5);

  // Text & Markdown formatters render triggered advisory checks cleanly
  const textOut = formatReportText(report);
  const mdOut = formatReportMarkdown(report);
  assert.match(textOut, /Remote URL advisory checks:/);
  assert.match(textOut, /NON_LOOPBACK_HTTP_REMOTE_URL/);
  assert.match(mdOut, /### Remote URL Advisory Checks/);
  assert.match(mdOut, /`NON_LOOPBACK_HTTP_REMOTE_URL`/);

  // Loopback-only config passes NON_LOOPBACK_HTTP_REMOTE_URL with empty warnings
  const loopbackOnly = auditConfig({
    mcpServers: {
      l1: { url: 'http://localhost:3000/mcp' },
      l2: { serverUrl: 'http://127.0.0.1:4000/mcp' },
      l3: { endpoint: 'http://[::1]:5000/mcp' },
    },
  });
  const loopAdvisory = loopbackOnly.advisoryChecks.find((c) => c.id === 'NON_LOOPBACK_HTTP_REMOTE_URL');
  assert.equal(loopAdvisory.status, 'PASS');
  assert.equal(loopAdvisory.count, 0);
  assert.equal(loopAdvisory.allowedLoopback.length, 3);
  assert.deepEqual(loopbackOnly.warnings, []);
});

test('classifyBlockedSsrfHost blocks RFC 1918, link-local, CGNAT, 0.0.0.0/8, and 127.0.0.0/8', () => {
  assert.match(classifyBlockedSsrfHost('10.0.0.1'), /rfc1918/);
  assert.match(classifyBlockedSsrfHost('172.16.0.1'), /rfc1918/);
  assert.match(classifyBlockedSsrfHost('172.31.255.255'), /rfc1918/);
  assert.match(classifyBlockedSsrfHost('192.168.1.10'), /rfc1918/);
  assert.match(classifyBlockedSsrfHost('169.254.169.254'), /link_local/);
  assert.match(classifyBlockedSsrfHost('100.64.0.1'), /cgnat/);
  assert.match(classifyBlockedSsrfHost('100.127.255.255'), /cgnat/);
  assert.match(classifyBlockedSsrfHost('0.0.0.0'), /unspecified/);
  assert.match(classifyBlockedSsrfHost('0.1.2.3'), /unspecified/);
  assert.match(classifyBlockedSsrfHost('127.0.0.1'), /loopback/);
  assert.match(classifyBlockedSsrfHost('127.0.0.2'), /loopback/);
});

test('classifyBlockedSsrfHost blocks cloud metadata hostnames including trailing-dot and case variants', () => {
  assert.match(classifyBlockedSsrfHost('metadata.google.internal'), /cloud_metadata_host/);
  assert.match(classifyBlockedSsrfHost('METADATA.GOOGLE.INTERNAL.'), /cloud_metadata_host/);
  assert.match(classifyBlockedSsrfHost('sub.metadata.google.internal'), /cloud_metadata_host/);
  assert.match(classifyBlockedSsrfHost('metadata.goog'), /cloud_metadata_host/);
  assert.match(classifyBlockedSsrfHost('instance-data'), /cloud_metadata_host/);
  assert.match(classifyBlockedSsrfHost('instance-data.'), /cloud_metadata_host/);
});

test('classifyBlockedSsrfHost blocks Node 22 hex and dotted IPv4-mapped IPv6 (::ffff:0:0/96)', () => {
  assert.match(classifyBlockedSsrfHost('[::ffff:a9fe:a9fe]'), /ipv4_mapped_ipv6:link_local/);
  assert.match(classifyBlockedSsrfHost('[::ffff:169.254.169.254]'), /ipv4_mapped_ipv6:link_local/);
  assert.match(classifyBlockedSsrfHost('0:0:0:0:0:ffff:a9fe:a9fe'), /ipv4_mapped_ipv6:link_local/);
  assert.match(classifyBlockedSsrfHost('[::ffff:7f00:1]'), /ipv4_mapped_ipv6:loopback/);
  assert.match(classifyBlockedSsrfHost('[::ffff:127.0.0.1]'), /ipv4_mapped_ipv6:loopback/);
  assert.match(classifyBlockedSsrfHost('[::ffff:c0a8:0101]'), /ipv4_mapped_ipv6:rfc1918/);
  assert.equal(classifyBlockedSsrfHost('[::ffff:101:101]'), null);
});

test('classifyBlockedSsrfHost blocks RFC 6052 NAT64 private/metadata and spares public NAT64', () => {
  assert.match(classifyBlockedSsrfHost('[64:ff9b::a9fe:a9fe]'), /nat64_64_ff9b:link_local/);
  assert.match(classifyBlockedSsrfHost('[64:ff9b::169.254.169.254]'), /nat64_64_ff9b:link_local/);
  assert.match(classifyBlockedSsrfHost('[64:ff9b::100.64.0.1]'), /nat64_64_ff9b:rfc6598_cgnat/);
  assert.match(classifyBlockedSsrfHost('[64:ff9b::10.0.0.1]'), /nat64_64_ff9b:rfc1918/);
  assert.match(classifyBlockedSsrfHost('[64:ff9b::7f00:1]'), /nat64_64_ff9b:loopback/);
  assert.equal(classifyBlockedSsrfHost('[64:ff9b::101:101]'), null);
});

test('classifyBlockedSsrfHost blocks IPv6 ULA, link-local, unspecified, and loopback', () => {
  assert.match(classifyBlockedSsrfHost('[fc00::1]'), /ipv6_ula/);
  assert.match(classifyBlockedSsrfHost('[fd12::1]'), /ipv6_ula/);
  assert.match(classifyBlockedSsrfHost('[fe80::1]'), /ipv6_link_local/);
  assert.match(classifyBlockedSsrfHost('[febf::1]'), /ipv6_link_local/);
  assert.match(classifyBlockedSsrfHost('fe80::1%eth0'), /ipv6_link_local/);
  assert.match(classifyBlockedSsrfHost('[::]'), /ipv6_unspecified/);
  assert.match(classifyBlockedSsrfHost('[::1]'), /ipv6_loopback/);
  assert.equal(classifyBlockedSsrfHost('[fec0::1]'), null);
});

test('classifyBlockedSsrfHost handles non-canonical numeric IPv4 forms and spares public hosts', () => {
  assert.match(classifyBlockedSsrfHost('0x7f000001'), /loopback/);
  assert.match(classifyBlockedSsrfHost('2852039166'), /link_local/);
  assert.equal(classifyBlockedSsrfHost('mcp.example.com'), null);
  assert.equal(classifyBlockedSsrfHost('100.63.255.254'), null);
  assert.equal(classifyBlockedSsrfHost('100.128.0.0'), null);
  assert.equal(classifyBlockedSsrfHost('172.32.0.1'), null);
  assert.equal(classifyBlockedSsrfHost('localhost.evil.example'), null);
  assert.equal(classifyBlockedSsrfHost('1.1.1.1'), null);
  assert.equal(classifyBlockedSsrfHost('[2001:4860:4860::8888]'), null);
  assert.equal(classifyBlockedSsrfHost('[64:ff9b::101:101]'), null);
});

test('SSRF_PRIVATE_REMOTE_URL flags required blocked vectors across URL fields and args', () => {
  const report = auditConfig({
    mcpServers: {
      cgnat: { url: 'https://100.64.0.1/mcp' },
      imds: { serverUrl: 'http://169.254.169.254/latest/meta-data' },
      mappedHex: { endpoint: 'https://[::ffff:a9fe:a9fe]/mcp' },
      nat64Blocked: { httpUrl: 'https://[64:ff9b::a9fe:a9fe]/mcp' },
      ula: { baseUrl: 'https://[fd12::1]/mcp' },
      linkLocal: { url: 'https://[fe80::1]/mcp' },
      metaHost: { command: 'npx', args: ['-y', 'mcp-remote@0.1.15', 'https://metadata.google.internal/computeMetadata/v1'] },
      zeroNet: { url: 'https://0.0.0.0/mcp' },
      unspecV6: { url: 'https://[::]/mcp' },
      mappedLoop: { url: 'https://[::ffff:127.0.0.1]/mcp' },
      rfc1918: { url: 'wss://192.168.1.50/mcp' },
    },
  });

  const ssrf = report.advisoryChecks.find((c) => c.id === 'SSRF_PRIVATE_REMOTE_URL');
  assert.equal(ssrf.status, 'FAIL');
  assert.equal(ssrf.severity, 'high');
  assert.equal(ssrf.count, 11);
  assert.ok(report.warnings.includes('SSRF_PRIVATE_REMOTE_URL'));
  assert.deepEqual(
    ssrf.findings.map((h) => h.server).sort(),
    ['cgnat', 'imds', 'linkLocal', 'mappedHex', 'mappedLoop', 'metaHost', 'nat64Blocked', 'rfc1918', 'ula', 'unspecV6', 'zeroNet'],
  );
});

test('SSRF_PRIVATE_REMOTE_URL spares explicit dev loopback and public hosts', () => {
  const report = auditConfig({
    mcpServers: {
      loopName: { url: 'http://localhost:3000/mcp' },
      loopV4: { serverUrl: 'http://127.0.0.1:8080/mcp' },
      loopV6: { endpoint: 'http://[::1]:9000/mcp' },
      loopSub: { url: 'http://dev.localhost:4000/mcp' },
      pubHost: { url: 'https://mcp.example.com/mcp' },
      pubCgnatEdge: { url: 'https://100.63.255.254/mcp' },
      pubNat64: { url: 'https://[64:ff9b::101:101]/mcp' },
    },
  });

  const ssrf = report.advisoryChecks.find((c) => c.id === 'SSRF_PRIVATE_REMOTE_URL');
  assert.equal(ssrf.status, 'PASS');
  assert.equal(ssrf.count, 0);
  assert.deepEqual(
    ssrf.allowedLoopback.map((entry) => entry.server).sort(),
    ['loopName', 'loopSub', 'loopV4', 'loopV6'],
  );
  assert.ok(!report.warnings.includes('SSRF_PRIVATE_REMOTE_URL'));
  assert.deepEqual(report.warnings, []);
});

test('SSRF_PRIVATE_REMOTE_URL preserves core score, findings, checksTotal, and CLI exit code', () => {
  const ssrfHttpsOnly = JSON.stringify({
    mcpServers: {
      imds: { url: 'https://169.254.169.254/mcp' },
      cgnat: { url: 'https://100.64.0.1/mcp' },
      meta: { url: 'https://metadata.google.internal/mcp' },
    },
  });

  const res = runCli(['-', '--format', 'json'], { input: ssrfHttpsOnly });
  assert.equal(res.status, 0, 'advisory SSRF check must not alter core CLI exit code');
  const report = JSON.parse(res.stdout);
  assert.equal(report.score, 100);
  assert.equal(report.verdict, 'PASS');
  assert.equal(report.checksTotal, 9);
  assert.equal(report.checksPassed, 9);
  assert.equal(report.counts.total, 0);
  assert.equal(report.findings.length, 0);
  assert.ok(report.warnings.includes('SSRF_PRIVATE_REMOTE_URL'));
  assert.equal(report.advisoryChecks.find((c) => c.id === 'SSRF_PRIVATE_REMOTE_URL').status, 'FAIL');
  assert.equal(report.advisoryChecks.find((c) => c.id === 'SSRF_PRIVATE_REMOTE_URL').count, 3);

  const textOut = formatReportText(report);
  const mdOut = formatReportMarkdown(report);
  assert.match(textOut, /SSRF_PRIVATE_REMOTE_URL/);
  assert.match(mdOut, /### Remote URL Advisory Checks/);
  assert.match(mdOut, /`SSRF_PRIVATE_REMOTE_URL`/);
});


