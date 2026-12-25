# mcp-client-config-doctor

[![CI](https://github.com/yibai2175-ai/mcp-client-config-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/mcp-client-config-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency **Node 22 ESM CLI**, library, and **GitHub Action** to diagnose and auto-repair `claude_desktop_config.json`, Claude Code `.mcp.json`, Cursor `.cursor/mcp.json`, and Windsurf `mcp_config.json` across **9 deterministic checks**.

- **Zero runtime dependencies** (Node.js `>=22.0.0` builtins only)
- **Safe `--fix` auto-repair** for trailing JSON commas and hardcoded static secrets (redacts to `${ENV_VAR}`)
- **Client-aware guidance** for Claude Desktop, Claude Code, Cursor, and Windsurf
- **CI-ready** with `text`, `json`, and `md` output formats, `--strict`, and exit codes `0` / `1` / `2`

---

## Visual Preview & Case Study

![Claude Desktop, Cursor, and Claude Code .mcp.json Config Diagnostics & Auto-Fix](https://yibai2175-ai.github.io/assets/devto/fig_5333154.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

---

## Quick Start

```bash
# Audit a config file directly
node bin/mcp-client-config-doctor.mjs examples/clean-multi-client.json

# Target a specific client profile and emit JSON
node bin/mcp-client-config-doctor.mjs .cursor/mcp.json --client cursor --format json

# Emit GitHub PR-comment Markdown report (with shields.io PASS/WARN/FAIL badge)
node bin/mcp-client-config-doctor.mjs examples/clean-multi-client.json --markdown

# Preview repaired Streamable HTTP JSON without mutating the source file
node bin/mcp-client-config-doctor.mjs examples/legacy-sse-and-secrets.json --fix-preview

# Auto-repair trailing commas and redact hardcoded secrets (preview first with --dry-run)
node bin/mcp-client-config-doctor.mjs claude_desktop_config.json --fix --dry-run
node bin/mcp-client-config-doctor.mjs claude_desktop_config.json --fix

# Pipe config from stdin (audit or repair)
cat .mcp.json | node bin/mcp-client-config-doctor.mjs - --client claude-code
cat .mcp.json | node bin/mcp-client-config-doctor.mjs - --fix > .mcp.fixed.json

# Run built-in self-test
node bin/mcp-client-config-doctor.mjs --self-test
```

When installed globally or via `npm link`, invoke directly as `mcp-client-config-doctor`.

---

## The 9 Deterministic Checks

| Check ID | Severity | Auto-fix | What It Detects |
| :--- | :---: | :---: | :--- |
| `JSON_SYNTAX_OR_TRAILING_COMMA` | `high` | Yes (commas) | Trailing commas before `}` / `]` and malformed JSON syntax that break strict MCP client parsers. |
| `MISSING_MCPSERVERS_ROOT` | `high` | No | Missing or invalid top-level `"mcpServers"` object (including wrong keys like `"servers"` or array roots). |
| `LEGACY_SSE_TRANSPORT` | `medium` | No | Deprecated `/sse` endpoints and `"type": "sse"` declarations; suggests Streamable HTTP (`/mcp`). |
| `NON_HTTPS_REMOTE_URL` | `high` / `low` | No | Plaintext `http://` or `ws://` remote URLs (`low` dev note for `localhost`, `127.0.0.1`, `[::1]`). |
| `HARDCODED_STATIC_SECRET` | `high` | Yes | Static API keys, bearer tokens, URL query secrets, basic-auth URLs, CLI flag secrets, and known token prefixes; redacts to `${ENV_VAR}` under `--fix`. |
| `UNPINNED_NPX_STDIO` | `medium` | No | `npx` / `pnpx` / `bunx` stdio servers without an exact semver pin (e.g., missing version, `@latest`, or range). |
| `MISSING_COMMAND_OR_URL` | `high` / `medium` | No | Server entries missing both `command` and `url`/`serverUrl`, malformed URLs, invalid `args`/`env`/`headers` types, or ambiguous `command` + `url` combos. |
| `WINDOWS_PATH_OR_WSL_TRAP` | `medium` | No | Unescaped single backslashes in raw JSON Windows paths, mixed `/` and `\` separators, corrupted escape sequences, and `wsl.exe` / `.exe` path mismatches. |
| `SERVER_OVERLOAD` | `medium` / `high` | No | Configs loading more than `10` MCP servers (`medium` for `11-15`, `high` for `>15`). |

### Additive Remote URL Advisory Checks (`advisoryChecks` / `warnings`)

In addition to the 9 core checks above (kept 100% backward-compatible in `CHECKS` and `checksTotal: 9`), remote URL entries across `url`, `serverUrl`, `httpUrl`, `baseUrl`, `endpoint`, and URL `args` are evaluated by four deterministic advisory checks:

| Advisory Check ID | Severity | Auto-fix | What It Detects |
| :--- | :---: | :---: | :--- |
| `TRAILING_SLASH_REMOTE_URL` | `medium` (`WARN`) | No | Remote MCP URLs with a trailing slash (e.g. `https://.../mcp/`), warning about `307` HTTP downgrade redirects and duplicate sessions observed in `26/36 = 72.2%` of live servers. |
| `NON_LOOPBACK_HTTP_REMOTE_URL` | `high` (`FAIL`) | No | Non-loopback plaintext `http://` remote MCP URLs (allows `http://localhost`, `http://127.0.0.1`, and `http://[::1]`). Uses core `NON_HTTPS_REMOTE_URL` for score penalty (zero double-counting). |
| `SSRF_PRIVATE_REMOTE_URL` | `high` (`FAIL`) | No | Remote MCP URLs targeting non-loopback RFC 1918 private space, `169.254.0.0/16` link-local/IMDS, cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`), RFC 6598 CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:0:0/96`, dotted or Node 22 hex), RFC 6052 NAT64 (`64:ff9b::/96`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), `0.0.0.0/8`, or `::` (via `classifyBlockedSsrfHost`). Spares explicit dev loopback (`localhost`, `127.0.0.1`, `[::1]`, `*.localhost`) and public hosts. Additive only — does not alter core score or exit code rules. |
| `SSRF_METADATA_TARGET` | `high` (`FAIL` / `PASS` / `SKIP`) | No | Scans **both** `mcpServers` and `servers` entries (`url`, `serverUrl`, `endpoint`, `httpUrl`, `baseUrl`, URL `args`) **and** URL-bearing or SSRF-relevant `env` values (`MCP_URL`, `OAUTH_ISSUER`, `RESOURCE_URL`, `CALLBACK_URL`, or any `env` string with `http://`/`https://`/cloud-metadata hostnames/IPv4-mapped/NAT64/link-local IPv6, skipping `NO_PROXY`) for IMDS (`169.254.169.254`), cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, `instance-data.ec2.internal`), RFC 1918, CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (dotted & hex), NAT64 (`64:ff9b::`), IPv6 ULA (`fc00::/7`), link-local (`fe80::/10` + raw/`%25`-encoded zone IDs), `0.0.0.0/8`, and `::` while sparing public hosts and explicit dev loopback (`localhost`, `*.localhost`, `127.0.0.1`, `[::1]`). Exposed alongside `advisorySummary` and `advisoryWarnings`. Additive non-scoring only — does not alter core score or exit code rules. |

---

## Supported MCP Clients

| `--client` | Client | Common Config Path(s) |
| :--- | :--- | :--- |
| `claude-desktop` | Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json`, `%APPDATA%\Claude\claude_desktop_config.json` |
| `claude-code` | Claude Code | `.mcp.json`, `~/.claude.json` |
| `cursor` | Cursor | `.cursor/mcp.json`, `~/.cursor/mcp.json` |
| `windsurf` | Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| `auto` | Auto-detect (default) | Infers from filename or config shape (`serverUrl`, `type: "http"`) |

---

## CLI Options & Exit Codes

```text
Usage: mcp-client-config-doctor <file|- (stdin)> [options]

Options:
  --client <name>             auto | claude-desktop | claude-code | cursor | windsurf (default: auto)
  --fix                       Auto-repair trailing commas and redact hardcoded secrets to ${ENV_VAR}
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
```

**Exit codes:**
- `0` — Audit passed (`PASS`, or `WARN` without `--strict` / `--fail-on` trigger)
- `1` — Audit failed (`score < min-score`, severity gate triggered, or unrecoverable JSON syntax error)
- `2` — Invalid CLI arguments, missing file, or unreadable input

---

## Verbatim CLI Output Examples

### `node bin/mcp-client-config-doctor.mjs examples/clean-multi-client.json --markdown`

````markdown
## MCP Client Config Doctor — `100/100 PASS`

![MCP Config Doctor PASS](https://img.shields.io/badge/MCP%20Config%20Doctor-100%2F100%20PASS-brightgreen)

- **Source:** `examples/clean-multi-client.json`
- **Client:** Claude Code (`claude-code`)
- **Servers:** 4 (recommended max: 10)
- **Checks passed:** 9/9
- **Findings:** 0 (`0` high, `0` medium, `0` low, `0` auto-fixable)

| Check | Status | Issues | Auto-fix |
| :--- | :---: | :---: | :---: |
| `JSON_SYNTAX_OR_TRAILING_COMMA` | PASS | 0 | yes |
| `MISSING_MCPSERVERS_ROOT` | PASS | 0 | no |
| `LEGACY_SSE_TRANSPORT` | PASS | 0 | no |
| `NON_HTTPS_REMOTE_URL` | PASS | 0 | no |
| `HARDCODED_STATIC_SECRET` | PASS | 0 | yes |
| `UNPINNED_NPX_STDIO` | PASS | 0 | no |
| `MISSING_COMMAND_OR_URL` | PASS | 0 | no |
| `WINDOWS_PATH_OR_WSL_TRAP` | PASS | 0 | no |
| `SERVER_OVERLOAD` | PASS | 0 | no |

> Diagnosed with [mcp-client-config-doctor](https://github.com/yibai2175-ai/mcp-client-config-doctor) · Browser tool: [EN](https://yibai2175-ai.github.io/tools/mcp-config-doctor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-config-doctor/)
````

### `node bin/mcp-client-config-doctor.mjs examples/legacy-sse-and-secrets.json --fix-preview`

```json
{
  "mcpServers": {
    "legacy-remote": {
      "type": "http",
      "url": "https://api.example.com/mcp?api_key=${API_KEY}",
      "headers": {
        "Authorization": "Bearer ${LEGACY_REMOTE_AUTHORIZATION_TOKEN}"
      }
    },
    "local-dev-mcp": {
      "url": "http://localhost:3333/mcp",
      "type": "http"
    },
    "stdio-with-static-secret": {
      "command": "npx",
      "args": [
        "-y",
        "@modelcontextprotocol/server-memory@0.6.2"
      ],
      "env": {
        "OPENAI_API_KEY": "${OPENAI_API_KEY}"
      }
    }
  }
}
```

---

## What `--fix` vs `--fix-preview` Repairs

`--fix` (in-place or `--out`) applies strictly safe, deterministic repairs:
1. Removes trailing commas outside JSON string literals (`JSON_SYNTAX_OR_TRAILING_COMMA`).
2. Redacts hardcoded secrets in `env`, `headers`, URL query parameters, embedded URL credentials, and CLI flags to `${ENV_VAR}` placeholders (`HARDCODED_STATIC_SECRET`).

`--fix-preview` (always non-mutating, stdout JSON only) additionally previews:
3. Renaming top-level `"servers"` to `"mcpServers"` and removing invalid field types (`args`, `env`, `headers`, empty/malformed URLs, non-object server entries, conflicting `command` + remote URL).
4. Migrating legacy SSE transport (`type`/`transport: "sse"`, `/sse` endpoints) to Streamable HTTP (`/mcp`, `"type": "http"`) and upgrading non-loopback `http://` / `ws://` URLs to `https://` / `wss://` (preserving `localhost` loopback for local dev).

Structural choices such as pinning `npx` versions, normalizing Windows/WSL paths, and trimming server count remain reported with actionable instructions.

---

## Sample Fixtures

| Fixture | Highlights | Score & Verdict |
| :--- | :--- | :---: |
| [`examples/clean-multi-client.json`](examples/clean-multi-client.json) | 4 servers: Streamable HTTP `/mcp` with `${ENV_VAR}` headers + pinned `npx` stdio | **`100/100 PASS`** (`9/9`) |
| [`examples/broken-claude-cursor.json`](examples/broken-claude-cursor.json) | 11 servers: trailing commas, unpinned `npx`, mixed Windows slash, `wsl.exe` trap, missing `command`/`url` | **`0/100 FAIL`** (`4/9`) |
| [`examples/legacy-sse-and-secrets.json`](examples/legacy-sse-and-secrets.json) | 3 servers: `type: "sse"`, `/sse` URL, public `http://`, `localhost` dev note, synthetic static secrets | **`0/100 FAIL`** (`6/9`) |

---

## ESM Library Usage

```js
import fs from 'node:fs';
import {
  auditConfigText,
  fixConfigText,
  previewFixConfigText,
  formatReportText,
  formatReportMarkdown,
} from './src/index.mjs';

const raw = fs.readFileSync('examples/clean-multi-client.json', 'utf8');
const report = auditConfigText(raw, {
  source: 'examples/clean-multi-client.json',
  client: 'claude-code',
});

console.log(report.score, report.verdict, report.checksPassed);
console.log(formatReportText(report));
console.log(formatReportMarkdown(report));

// Optional safe auto-repair or non-mutating Streamable HTTP preview
const fixed = fixConfigText(raw);
if (fixed.changed) {
  console.log(fixed.fixesApplied);
}
const preview = previewFixConfigText(raw);
console.log(preview.text);
```

---

## GitHub Action

Gate pull requests whenever MCP client configs change:

```yaml
name: MCP Client Config Doctor
on: [push, pull_request]

jobs:
  config-doctor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yibai2175-ai/mcp-client-config-doctor@v1.0.0
        with:
          file: .mcp.json
          client: claude-code
          min-score: '80'
          fail-on: high
```

Outputs exposed: `score`, `verdict`, `client`, `server-count`, `checks-passed`, `findings-total`, `fixable-count`, and `fixes-applied`. A Markdown summary table is appended to `$GITHUB_STEP_SUMMARY`.

---

## Free Browser Tool, Production Templates & Implementation Sprint

- **Free Browser Config Doctor (no install):** [MCP Client Config Doctor (EN)](https://yibai2175-ai.github.io/tools/mcp-config-doctor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-config-doctor/)
- **Live Remote MCP Reference Server (ActionBridge MCP `v2.2.0` — live rev `actionbridge-mcp-00077-zzk` (`608/608` tests passing) / `main 624a175` (`632/632` tests passing), `22` live read-only `/mcp` tools, `44` presets + 1-click Markdown Audit Report + shareable `?tool=&preset=&autorun=1` deep links, `5,883` tok / `95/100 PASS` / `BURIED_NORMATIVE_CONSTRAINT`, `30/30` EN/JP browser tools / `60` pages, 24-model `/lab v6.5`, [Glama MCP Connector (`TDQS 4.2/5.0`)](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp)):** `https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/mcp`
- **Pack 06 `v6.0` — 22 Production MCP OAuth 2.1 Server Templates (66 Tools):** [Get Pack 06 `v6.0` on Gumroad — `$19` with code `MCP19`](https://yibai4.gumroad.com/l/wzhtph) (reg. `$29`)
- **All-Access Bundle v5.0 (Packs 01-06):** [Get All-Access Bundle v5.0 on Gumroad — `$45` with code `BUNDLE45` (`67% OFF`, `$135 → $45`, reg. `$59`)](https://yibai4.gumroad.com/l/hrtmnw)
- **Done-For-You 48-Hour MCP Audit & OAuth 2.1 Migration Sprint (`$149`):** [Book the 48h Sprint on Gumroad](https://yibai4.gumroad.com/l/tzjabr)

Related open-source tools by **Yibai Studio / ActionBridge Labs**:
- [`mcp-security-audit`](https://github.com/yibai2175-ai/mcp-security-audit) — 10-check MCP security & tool-poisoning auditor (CLI + GitHub Action).
- [`mcp-token-budget-guard`](https://github.com/yibai2175-ai/mcp-token-budget-guard) — 8-check MCP tool schema token-bloat auditor plus the `BURIED_NORMATIVE_CONSTRAINT` compression-survival check (CLI + GitHub Action).
- [`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe) — Probe live remote MCP servers for RFC 9728 Protected Resource Metadata and PKCE `S256`, plus additive `HTTPS_DOWNGRADE_REDIRECT` and `BROWSER_ORIGIN_BLOCKED` advisory checks.
- [`openapi-to-mcp-ts`](https://github.com/yibai2175-ai/openapi-to-mcp-ts) — Convert OpenAPI 3.0/3.1 specs into MCP `tools.json`, Zod schemas, and a Streamable HTTP handler.
- [`mcp-oauth21-starter`](https://github.com/yibai2175-ai/mcp-oauth21-starter) — Minimal OAuth 2.1 + PKCE `S256` + RFC 9728 MCP starter template.

---

## Development

```bash
npm run check      # node --check syntax verification
npm run self-test  # Built-in CLI self-test (17 assertions)
npm test           # 58-test node:test suite
```

---

## Live Playground & 2026 Compliance Benchmark

Test real Streamable HTTP MCP workflows across **`22` live read-only `/mcp` tools (`44` presets + 1-click Markdown Audit Report + shareable `?tool=&preset=&autorun=1` deep links; `5,883` tok / `95/100 PASS`, `BURIED_NORMATIVE_CONSTRAINT`)** and explore **`30/30` EN/JP free browser tools (`60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)**:

- **Historical 40-Server Snapshot (`2026-12-22`, `28` OAuth / `12` public; expanded to 52 servers — `228/379` PASS, `60.2%` — in the live report):** **`182/286` applicable checks PASS (`63.6%`)** · **`3/40` (`7.5%`) perfect `7/7`** (`ActionBridge MCP`, `WorkOS`, `Firecrawl`) · **`34/40` (`85.0%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`23/40` (`57.5%`)** failing `OPTIONS` CORS preflight · **`22/40` (`55.0%`)** failing `/mcp/` trailing-slash safety · **`5/28` (`17.9%`)** invalid/missing RFC 9728 Protected Resource Metadata · **`7/14` (`50.0%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the 10-public-server token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 22-Tool MCP Playground (`v2.2.0`)** (`44` presets + 1-click Markdown Audit Report + `?tool=&preset=&autorun=1` deep links) | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Dogfood Audit (`5,883` tok / `95/100 PASS`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) |
| **Glama MCP Connector (`TDQS 4.2/5.0`)** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **52-Server 2026 Compliance Benchmark Report** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) |
| **Free Browser Tools Hub (`30/30` EN/JP, `60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)** | [EN](https://yibai2175-ai.github.io/tools/) · [JP](https://yibai2175-ai.github.io/jp/tools/) |
| **Tool #23: RFC 9728 PRM JSON & `WWW-Authenticate` Generator** | [EN](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JP](https://yibai2175-ai.github.io/jp/tools/rfc9728-prm-json-generator/) |
| **Tool #24: OAuth 2.1 JWT `aud`/`iss`/`scope` & PKCE Inspector** | [EN](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-jwt-aud-pkce-inspector/) |
| **Tool #25: `stdio` → Streamable HTTP + OAuth 2.1 Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-stdio-to-streamable-http-migrator/) |
| **Tool #26: `307/308` Redirect, CORS & JSON-RPC Simulator** (`7` scenarios + Caddy, `HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`) | [EN](https://yibai2175-ai.github.io/tools/mcp-error-cors-redirect-simulator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-error-cors-redirect-simulator/) |
| **Tool #27: Legacy HTTP+SSE → Streamable HTTP Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-sse-to-streamable-http-migrator/) |
| **Tool #28: OAuth 2.1 Least-Privilege Scope & Step-Up Auth Designer** | [EN](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-oauth-scope-matrix-designer/) |
| **Tool #29: DCR vs CIMD Client Registration Advisor** | [EN](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-dcr-cimd-registration-advisor/) |
| **Tool #30: MCP Compliance Readiness Scorecard** | [EN](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-compliance-readiness-scorecard/) |
| **Pack 06 `v6.0` — Production MCP & OAuth 2.1 Kit (`$19` w/ `MCP19`)** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Bundle v5.0 (Packs 01-06)** (`$135 → $45` w/ `BUNDLE45`, `67% OFF`, reg. `$59`) | [yibai4.gumroad.com/l/hrtmnw](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint (`$149`)** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License

MIT © 2026 **Yibai Studio / ActionBridge Labs** (`yibai2175@gmail.com`)
