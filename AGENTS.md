# AGENTS.md — mcp-client-config-doctor

Zero-dependency Node 22 ESM CLI, library, and GitHub Action diagnosing and auto-fixing MCP client configs across 9 deterministic checks.

## 1. Architecture & Key Paths
- `src/index.mjs` — 9 deterministic checks, client profiles (Claude Desktop/Code, Cursor, Windsurf), and safe `--fix` repair engine (ESM export).
- `bin/mcp-client-config-doctor.mjs` — CLI entrypoint (`--client`, `--format`, `--fix`, `--strict`, `--self-test`).
- `test/selftest.mjs` — unit and integration test suite.
- `examples/` — fixture configs (`clean-multi-client.json`, `broken-claude-cursor.json`, `legacy-sse-and-secrets.json`).
- `action.yml` & `.github/workflows/ci.yml` — GitHub Action definition and CI workflow.

## 2. Verification Commands
- `npm run check` — syntax-checks `src/index.mjs`, `bin/mcp-client-config-doctor.mjs`, and `test/selftest.mjs`.
- `npm test` — runs `node test/selftest.mjs`.
- `npm run self-test` — runs `node bin/mcp-client-config-doctor.mjs --self-test`.
- Smoke check: `node bin/mcp-client-config-doctor.mjs examples/clean-multi-client.json` (exit `0`) and `examples/broken-claude-cursor.json` (exit `1`).

## 3. Non-Negotiable Invariants
- **Zero dependencies & Node >= 22**: use Node 22 built-ins only; never introduce third-party packages.
- **Determinism & safe auto-fix**: keep `--fix` secret redaction (`${ENV_VAR}`), exit codes (`0`/`1`/`2`), and `text`/`json`/`md` contracts stable.
- **No retired subscription copy**: never introduce retired monthly subscription wording in docs, CLI output, or fixtures.
- **Public OPSEC hygiene**: never commit internal Drive IDs, private emails/drafts, local filesystem paths, real secrets, or personal identifying info.
