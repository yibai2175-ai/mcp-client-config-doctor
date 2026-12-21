import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CHECKS,
  VERSION,
  auditConfig,
  auditConfigText,
  detectClient,
  fixConfigText,
  formatReportMarkdown,
  formatReportText,
  parseConfigText,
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
