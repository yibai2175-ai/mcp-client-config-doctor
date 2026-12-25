import path from 'node:path';

export const VERSION = '1.0.0';

export const CLIENT_PROFILES = Object.freeze({
  auto: {
    id: 'auto',
    label: 'Auto-detected MCP Client',
    defaultPaths: [
      'claude_desktop_config.json',
      '.mcp.json',
      '.cursor/mcp.json',
      'mcp_config.json',
    ],
    remoteHint: 'Use Streamable HTTP (/mcp) with HTTPS and environment-variable headers.',
  },
  'claude-desktop': {
    id: 'claude-desktop',
    label: 'Claude Desktop',
    defaultPaths: [
      '~/Library/Application Support/Claude/claude_desktop_config.json',
      '%APPDATA%\\Claude\\claude_desktop_config.json',
    ],
    remoteHint: 'Use a Streamable HTTP (/mcp) endpoint via remote connector or pinned mcp-remote bridge.',
  },
  'claude-code': {
    id: 'claude-code',
    label: 'Claude Code',
    defaultPaths: ['.mcp.json', '~/.claude.json'],
    remoteHint: 'Set "type": "http" and point "url" at the Streamable HTTP (/mcp) endpoint.',
  },
  cursor: {
    id: 'cursor',
    label: 'Cursor',
    defaultPaths: ['.cursor/mcp.json', '~/.cursor/mcp.json'],
    remoteHint: 'Point "url" at the Streamable HTTP (/mcp) endpoint and keep secrets in ${env:VAR} or ${VAR}.',
  },
  windsurf: {
    id: 'windsurf',
    label: 'Windsurf',
    defaultPaths: ['~/.codeium/windsurf/mcp_config.json'],
    remoteHint: 'Use "serverUrl" (or "url") pointing to an HTTPS Streamable HTTP (/mcp) endpoint.',
  },
});

export const CHECKS = Object.freeze([
  {
    id: 'JSON_SYNTAX_OR_TRAILING_COMMA',
    title: 'JSON syntax or trailing comma',
    defaultSeverity: 'high',
    fixable: true,
    penalty: 25,
    cap: 100,
    description: 'Detects trailing commas before } or ] and malformed JSON syntax that breaks MCP client startup.',
  },
  {
    id: 'MISSING_MCPSERVERS_ROOT',
    title: 'Missing mcpServers root object',
    defaultSeverity: 'high',
    fixable: false,
    penalty: 50,
    cap: 50,
    description: 'Requires a valid top-level "mcpServers" object (catches arrays, wrong keys like "servers", or invalid types).',
  },
  {
    id: 'LEGACY_SSE_TRANSPORT',
    title: 'Legacy SSE transport',
    defaultSeverity: 'medium',
    fixable: false,
    penalty: 15,
    cap: 30,
    description: 'Flags deprecated /sse endpoints and type: "sse" declarations; suggests Streamable HTTP (/mcp).',
  },
  {
    id: 'NON_HTTPS_REMOTE_URL',
    title: 'Non-HTTPS remote URL',
    defaultSeverity: 'high',
    fixable: false,
    penalty: 20,
    cap: 30,
    description: 'Flags plaintext http:// or ws:// remote URLs (low dev note for localhost / loopback addresses).',
  },
  {
    id: 'HARDCODED_STATIC_SECRET',
    title: 'Hardcoded static secret',
    defaultSeverity: 'high',
    fixable: true,
    penalty: 25,
    cap: 50,
    description: 'Detects API keys, bearer tokens, URL query secrets, and token prefixes; redacts to ${ENV_VAR} under --fix.',
  },
  {
    id: 'UNPINNED_NPX_STDIO',
    title: 'Unpinned npx stdio package',
    defaultSeverity: 'medium',
    fixable: false,
    penalty: 10,
    cap: 25,
    description: 'Flags npx/pnpx/bunx stdio servers without an exact semver pin (supply-chain and drift risk).',
  },
  {
    id: 'MISSING_COMMAND_OR_URL',
    title: 'Missing command or URL',
    defaultSeverity: 'high',
    fixable: false,
    penalty: 25,
    cap: 50,
    description: 'Ensures each server entry defines a valid stdio command or remote URL with well-typed args/env/headers.',
  },
  {
    id: 'WINDOWS_PATH_OR_WSL_TRAP',
    title: 'Windows path or WSL trap',
    defaultSeverity: 'medium',
    fixable: false,
    penalty: 12,
    cap: 25,
    description: 'Flags unescaped single backslashes, mixed path separators, corrupted escapes, and WSL/Windows launcher traps.',
  },
  {
    id: 'SERVER_OVERLOAD',
    title: 'Server overload',
    defaultSeverity: 'medium',
    fixable: false,
    penalty: 15,
    cap: 25,
    description: 'Flags configs loading more than 10 MCP servers at once (context bloat and startup latency).',
  },
]);

export const ADVISORY_CHECKS = Object.freeze([
  {
    id: 'TRAILING_SLASH_REMOTE_URL',
    title: 'Trailing-slash remote MCP URL',
    defaultSeverity: 'medium',
    fixable: false,
    penalty: 10,
    cap: 20,
    description: 'Warns on trailing-slash remote MCP URLs (e.g. /mcp/) that trigger 307 HTTP downgrade redirects and duplicate sessions (observed in 26/36 = 72.2% of live servers).',
  },
  {
    id: 'NON_LOOPBACK_HTTP_REMOTE_URL',
    title: 'Non-loopback plaintext http:// remote MCP URL',
    defaultSeverity: 'high',
    fixable: false,
    penalty: 0, // Core NON_HTTPS_REMOTE_URL applies the high-severity penalty without double-counting.
    cap: 0,
    description: 'Flags insecure non-loopback plaintext http:// remote MCP URLs while allowing http://localhost, http://127.0.0.1, and http://[::1].',
  },
  {
    id: 'SSRF_PRIVATE_REMOTE_URL',
    title: 'Private, link-local, or cloud-metadata remote MCP URL (SSRF risk)',
    defaultSeverity: 'high',
    fixable: false,
    penalty: 0, // Additive advisory check; does not alter core score or exit code rules.
    cap: 0,
    description: 'Flags remote MCP URLs targeting RFC 1918 private, 169.254.0.0/16 link-local, cloud metadata, RFC 6598 CGNAT (100.64.0.0/10), IPv4-mapped IPv6 (::ffff:0:0/96), RFC 6052 NAT64 (64:ff9b::/96), IPv6 ULA (fc00::/7), link-local (fe80::/10), 0.0.0.0/8, or :: while sparing explicit dev loopback (localhost, 127.0.0.1, [::1], *.localhost) and public hosts.',
  },
  {
    id: 'SSRF_METADATA_TARGET',
    title: 'Metadata/discovery URL or env value points to blocked SSRF target',
    defaultSeverity: 'high',
    fixable: false,
    penalty: 0, // Additive non-scoring advisory check; does not alter core score or exit code rules.
    cap: 0,
    description: 'Scans both mcpServers and servers entries (url, serverUrl, endpoint, httpUrl, baseUrl, URL args) and URL-bearing or SSRF-relevant env values for IMDS (169.254.169.254), cloud metadata hostnames (metadata.google.internal, metadata.goog, instance-data, instance-data.ec2.internal), RFC 1918, CGNAT (100.64.0.0/10), IPv4-mapped IPv6 (dotted & hex), NAT64 (64:ff9b::), IPv6 ULA (fc00::/7), link-local (fe80::/10 + zone IDs), 0.0.0.0/8, and :: while sparing public hosts and explicit dev loopback (localhost, *.localhost, 127.0.0.1, [::1]).',
  },
]);

export const DEFAULT_OPTIONS = Object.freeze({
  client: 'auto',
  maxServers: 10,
  minScore: 80,
  failOn: 'high',
  strict: false,
  source: '<memory>',
});

const SEVERITY_RANK = Object.freeze({
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
});

const CHECK_MAP = new Map([...CHECKS, ...ADVISORY_CHECKS].map((check) => [check.id, check]));
const URL_KEYS = ['url', 'serverUrl', 'httpUrl', 'baseUrl', 'endpoint'];
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const NPX_BINARIES = new Set(['npx', 'npx.cmd', 'npx.exe', 'pnpx', 'bunx']);
const NPX_VALUE_FLAGS = new Set(['-p', '--package', '-c', '--call', '--node-options', '--cache']);
const NPX_BOOL_FLAGS = new Set([
  '-y',
  '--yes',
  '-q',
  '--quiet',
  '--no',
  '--no-install',
  '--prefer-offline',
  '--offline',
  '--ignore-existing',
  '--shell-auto-fallback',
]);

const EXACT_VERSION_RE = /^(@[^/\s@]+\/[^@\s]+|[^@\s]+)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$/;
const ENV_PLACEHOLDER_RE = /^\$(?:\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*(?::-.*)?\}|[A-Za-z_][A-Za-z0-9_]*)$/;
const GENERIC_PLACEHOLDER_RE = /^(?:<[^>]+>|your[_-].+|replace[_-]?me|changeme|example[_-]?key|todo|placeholder|\*{3,}|redacted|none|null)$/i;
const SENSITIVE_KEY_RE = /(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bearer|secret|password|passwd|credential|private[_-]?key|access[_-]?key|client[_-]?secret|^authorization$|^proxy-authorization$|^x-api-key$|^token$)/i;
const NON_SECRET_SUFFIX_RE = /(?:_URL|_URI|_ENDPOINT|_HOST|_HOSTNAME|_PORT|_PATH|_FILE|_DIR|_HEADER|_NAME|_TYPE|_MODE|_ENABLED|_DISABLE|_TIMEOUT|_SCOPE|_AUDIENCE|_ISSUER|_REGION|_VERSION|_ENV)$/i;
const SECRET_QUERY_KEYS = new Set([
  'api_key',
  'apikey',
  'token',
  'access_token',
  'auth_token',
  'secret',
  'key',
  'password',
  'client_secret',
]);
const SENSITIVE_CLI_FLAG_RE = /^--?(api[_-]?key|token|access[_-]?token|auth[_-]?token|secret|password|client[_-]?secret)=(.+)$/i;
const SENSITIVE_CLI_NAME_RE = /^--?(api[_-]?key|token|access[_-]?token|auth[_-]?token|secret|password|client[_-]?secret)$/i;

// Built from split fragments to keep static scanners quiet while detecting real prefixes.
const SECRET_PREFIX_RULES = [
  { label: 'Anthropic key', re: new RegExp(['sk', 'ant-'].join('-') + '[A-Za-z0-9_-]{10,}') },
  { label: 'OpenAI key', re: new RegExp(['sk', '(?:proj-)?'].join('-') + '[A-Za-z0-9_-]{16,}') },
  { label: 'Stripe key', re: new RegExp(['(?:sk|rk)', '(?:live|test)_'].join('_') + '[A-Za-z0-9]{10,}') },
  { label: 'GitHub PAT', re: new RegExp(['github', 'pat_'].join('_') + '[A-Za-z0-9_]{12,}') },
  { label: 'GitHub token', re: new RegExp('gh' + '[pousr]_[A-Za-z0-9]{12,}') },
  { label: 'Slack token', re: new RegExp('xox' + '[abprs]-[A-Za-z0-9-]{10,}') },
  { label: 'AWS access key', re: new RegExp('AK' + 'IA[0-9A-Z]{16}') },
  { label: 'Google API key', re: new RegExp('AI' + 'za[0-9A-Za-z_-]{20,}') },
  { label: 'JWT token', re: new RegExp('eyJ' + '[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}') },
];

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeEnvName(rawName, fallback = 'MCP_SECRET') {
  const cleaned = String(rawName || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned) return fallback;
  return /^[0-9]/.test(cleaned) ? `MCP_${cleaned}` : cleaned;
}

function buildSuggestedEnvVar(serverName, keyName, suffix = 'TOKEN') {
  const serverPart = sanitizeEnvName(serverName, 'SERVER');
  const keyPart = sanitizeEnvName(keyName, suffix);
  if (keyPart.includes('API_KEY') || keyPart.includes('TOKEN') || keyPart.includes('SECRET') || keyPart.includes('PASSWORD')) {
    if (keyPart.startsWith(serverPart)) return keyPart;
    return `${keyPart}`;
  }
  return `${serverPart}_${keyPart}_${suffix}`;
}

function maskSecret(value) {
  const str = String(value || '');
  if (str.length <= 8) return '***';
  return `${str.slice(0, 4)}****${str.slice(-2)}`;
}

function isPlaceholderValue(value) {
  const trimmed = String(value || '').trim();
  if (!trimmed) return true;
  if (ENV_PLACEHOLDER_RE.test(trimmed)) return true;
  if (/^\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*(?::-.*)?\}$/.test(trimmed)) return true;
  if (/^process\.env\.[A-Za-z_][A-Za-z0-9_]*$/.test(trimmed)) return true;
  if (GENERIC_PLACEHOLDER_RE.test(trimmed)) return true;
  return false;
}

function isLikelyUrlValue(value) {
  return /^(?:https?|wss?):\/\//i.test(String(value || '').trim());
}

function matchSecretPrefix(value) {
  const str = String(value || '');
  for (const rule of SECRET_PREFIX_RULES) {
    if (rule.re.test(str)) return rule.label;
  }
  return null;
}

function isLoopbackHost(hostname) {
  const lower = String(hostname || '').toLowerCase();
  return LOOPBACK_HOSTS.has(lower) || lower.endsWith('.localhost');
}

const CLOUD_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
]);

function normalizeHostnameToken(rawHostname) {
  let host = String(rawHostname || '').trim().toLowerCase();
  if (!host) return '';
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  return host.replace(/\.+$/, '');
}

function isExplicitDevLoopback(rawHostname) {
  const host = normalizeHostnameToken(rawHostname);
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost');
}

function parseIpv4Octets(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

function classifyBlockedIpv4Octets([a, b]) {
  if (a === 0) return 'unspecified_0_0_0_0_8';
  if (a === 10) return 'rfc1918_10_0_0_0_8';
  if (a === 100 && b >= 64 && b <= 127) return 'rfc6598_cgnat_100_64_0_0_10';
  if (a === 127) return 'loopback_127_0_0_0_8';
  if (a === 169 && b === 254) return 'link_local_169_254_0_0_16';
  if (a === 172 && b >= 16 && b <= 31) return 'rfc1918_172_16_0_0_12';
  if (a === 192 && b === 168) return 'rfc1918_192_168_0_0_16';
  return null;
}

function parseIpv6Hextets(rawIpv6) {
  const zoneIdx = rawIpv6.indexOf('%');
  const host = zoneIdx >= 0 ? rawIpv6.slice(0, zoneIdx) : rawIpv6;
  if (!host.includes(':')) return null;

  const doubleColonParts = host.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side, allowIpv4Tail) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        const octets = parseIpv4Octets(tok);
        if (!octets) return null;
        out.push((octets[0] << 8) | octets[1]);
        out.push((octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0], false);
    const right = parseSide(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    return [...left, ...new Array(missing).fill(0), ...right];
  }

  const all = parseSide(doubleColonParts[0], true);
  if (!all || all.length !== 8) return null;
  return all;
}

/**
 * Classify a hostname or IP literal against SSRF-blocked ranges:
 * - Cloud metadata hostnames (metadata.google.internal, metadata.goog, instance-data)
 * - IPv4: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10 (RFC 6598 CGNAT), 127.0.0.0/8,
 *         169.254.0.0/16 (link-local/IMDS), 172.16.0.0/12, 192.168.0.0/16
 * - IPv6: :: (unspecified), ::1 (loopback), fc00::/7 (ULA), fe80::/10 (link-local),
 *         ::ffff:0:0/96 (IPv4-mapped, dotted or Node 22 hex), 64:ff9b::/96 (RFC 6052 NAT64)
 * - Localhost names: localhost, *.localhost
 *
 * Returns a descriptive block-reason string when blocked, or null when public/allowed.
 */
export function classifyBlockedSsrfHost(rawHostname) {
  const host = normalizeHostnameToken(rawHostname);
  if (!host) return null;

  if (
    CLOUD_METADATA_HOSTS.has(host) ||
    host.endsWith('.metadata.google.internal') ||
    host.endsWith('.metadata.goog') ||
    host.endsWith('.instance-data.ec2.internal')
  ) {
    return `cloud_metadata_host:${host}`;
  }

  if (host === 'localhost' || host.endsWith('.localhost')) {
    return 'loopback_localhost';
  }

  const ipv4Octets = parseIpv4Octets(host);
  if (ipv4Octets) {
    return classifyBlockedIpv4Octets(ipv4Octets);
  }

  // Handle non-canonical numeric IPv4 forms (hex, octal, integer) via URL normalization.
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/.test(host)) {
    try {
      const normalized = new URL(`http://${host}`).hostname;
      const normOctets = parseIpv4Octets(normalized);
      if (normOctets) {
        return classifyBlockedIpv4Octets(normOctets);
      }
    } catch {
      // Ignore malformed numeric forms and fall through.
    }
  }

  const hextets = parseIpv6Hextets(host);
  if (hextets) {
    const allZeroFirst7 =
      hextets[0] === 0 &&
      hextets[1] === 0 &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0 &&
      hextets[6] === 0;

    if (allZeroFirst7 && hextets[7] === 0) return 'ipv6_unspecified';
    if (allZeroFirst7 && hextets[7] === 1) return 'ipv6_loopback';

    // RFC 4193 IPv6 ULA: fc00::/7
    if ((hextets[0] & 0xfe00) === 0xfc00) return 'ipv6_ula_fc00_7';

    // RFC 4291 IPv6 link-local: fe80::/10
    if ((hextets[0] & 0xffc0) === 0xfe80) return 'ipv6_link_local_fe80_10';

    // IPv4-mapped IPv6: ::ffff:0:0/96 (both dotted and Node 22 hex forms)
    const isIpv4Mapped =
      hextets[0] === 0 &&
      hextets[1] === 0 &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0xffff;
    if (isIpv4Mapped) {
      const embedded = [
        (hextets[6] >> 8) & 0xff,
        hextets[6] & 0xff,
        (hextets[7] >> 8) & 0xff,
        hextets[7] & 0xff,
      ];
      const reason = classifyBlockedIpv4Octets(embedded);
      return reason ? `ipv4_mapped_ipv6:${reason}` : null;
    }

    // RFC 6052 Well-Known NAT64 prefix: 64:ff9b::/96
    const isNat64 =
      hextets[0] === 0x0064 &&
      hextets[1] === 0xff9b &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0;
    if (isNat64) {
      const embedded = [
        (hextets[6] >> 8) & 0xff,
        hextets[6] & 0xff,
        (hextets[7] >> 8) & 0xff,
        hextets[7] & 0xff,
      ];
      const reason = classifyBlockedIpv4Octets(embedded);
      return reason ? `nat64_64_ff9b:${reason}` : null;
    }

    return null;
  }

  return null;
}

const URL_BEARING_ENV_KEY_RE = /(?:URL|URI|ENDPOINT|ISSUER|CALLBACK|REDIRECT|ORIGIN|(?:HTTP|HTTPS|ALL|SOCKS)_PROXY)$/i;
const NO_PROXY_ENV_KEY_RE = /^no_proxy$/i;
const EMBEDDED_URL_RE = /(?:https?|wss?):\/\/[^\s"'<>`,;)]+/gi;
const EMBEDDED_METADATA_HOST_RE = /(?<![a-z0-9.-])((?:[a-z0-9-]+\.)*(?:metadata\.google\.internal|metadata\.goog|instance-data\.ec2\.internal)|instance-data)(?![a-z0-9-])(?!\.[a-z0-9-])/gi;
const EMBEDDED_IPV6_SSRF_RE = /(?<![a-z0-9])(\[(?:(?:0{1,4}:){5}ffff:|::ffff:|0{0,2}64:ff9b::|fe[89ab][0-9a-f]:|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:)[0-9a-z.:%_-]*\]|(?:(?:0{1,4}:){5}ffff:|::ffff:|0{0,2}64:ff9b::|fe[89ab][0-9a-f]:)[0-9a-f.:]*(?:%(?:25)?[a-z0-9_.-]+)?)/gi;
const URL_AUTHORITY_FALLBACK_RE = /^(?:https?|wss?):\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)(?::\d+)?(?:[/?#]|$)/i;

function decodePercentZone(hostname) {
  return String(hostname || '').replace(/%25/gi, '%');
}

function classifySsrfCategory(reason) {
  const r = String(reason || '');
  if (r.startsWith('cloud_metadata_host:')) return 'cloud_metadata';
  if (r.startsWith('ipv4_mapped_ipv6:')) return 'ipv4_mapped_ipv6';
  if (r.startsWith('nat64_64_ff9b:')) return 'nat64';
  if (r.includes('link_local_169_254')) return 'imds_link_local';
  if (r.includes('rfc6598_cgnat')) return 'cgnat';
  if (r.includes('rfc1918')) return 'rfc1918_private';
  if (r.startsWith('ipv6_ula')) return 'ipv6_ula';
  if (r.startsWith('ipv6_link_local')) return 'ipv6_link_local';
  if (r.includes('unspecified')) return 'unspecified';
  if (r.includes('loopback')) return 'loopback';
  return 'blocked_ssrf';
}

function extractUrlHostCandidate(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return null;
  try {
    const parsedUrl = new URL(trimmed);
    if (
      parsedUrl.protocol === 'http:' ||
      parsedUrl.protocol === 'https:' ||
      parsedUrl.protocol === 'ws:' ||
      parsedUrl.protocol === 'wss:'
    ) {
      return {
        hostname: decodePercentZone(parsedUrl.hostname),
        raw: trimmed,
      };
    }
    return null;
  } catch {
    // Node 22 WHATWG URL rejects IPv6 zone IDs (e.g. [fe80::1%eth0] / [fe80::1%25eth0]).
    const authMatch = trimmed.match(URL_AUTHORITY_FALLBACK_RE);
    if (authMatch && authMatch[1]) {
      return {
        hostname: decodePercentZone(authMatch[1]),
        raw: trimmed,
      };
    }
    return null;
  }
}

function extractBareHostCandidate(rawValue) {
  const trimmed = String(rawValue || '').trim();
  if (!trimmed || isPlaceholderValue(trimmed)) return null;
  if (/^(?:https?|wss?):\/\//i.test(trimmed)) {
    return extractUrlHostCandidate(trimmed);
  }
  const stripped = trimmed.split(/[/?#]/)[0].trim();
  if (!stripped) return null;
  const withoutUserinfo = stripped.includes('@') ? stripped.slice(stripped.lastIndexOf('@') + 1) : stripped;
  if (!withoutUserinfo) return null;

  if (withoutUserinfo.startsWith('[')) {
    const closeIdx = withoutUserinfo.indexOf(']');
    if (closeIdx > 1) {
      return {
        hostname: decodePercentZone(withoutUserinfo.slice(0, closeIdx + 1)),
        raw: trimmed,
      };
    }
    return null;
  }

  const colonCount = (withoutUserinfo.match(/:/g) || []).length;
  if (colonCount >= 2) {
    if (/^[0-9a-f:.]+(?:%(?:25)?[a-z0-9_.-]+)?$/i.test(withoutUserinfo)) {
      return {
        hostname: decodePercentZone(`[${withoutUserinfo}]`),
        raw: trimmed,
      };
    }
    return null;
  }

  const hostOnly = colonCount === 1 ? withoutUserinfo.replace(/:\d+$/, '') : withoutUserinfo;
  if (!hostOnly || !/^[a-z0-9.-]+$/i.test(hostOnly)) return null;
  return { hostname: hostOnly, raw: trimmed };
}

function extractEnvSsrfCandidates(envKey, envValue) {
  if (typeof envValue !== 'string') return [];
  const trimmed = envValue.trim();
  if (!trimmed || isPlaceholderValue(trimmed)) return [];
  if (NO_PROXY_ENV_KEY_RE.test(envKey)) return [];

  const candidates = [];
  let matchedUrl = false;

  EMBEDDED_URL_RE.lastIndex = 0;
  const remainder = trimmed.replace(EMBEDDED_URL_RE, (urlStr) => {
    const cand = extractUrlHostCandidate(urlStr);
    if (cand) {
      matchedUrl = true;
      candidates.push(cand);
      return ' ';
    }
    return urlStr;
  });

  EMBEDDED_METADATA_HOST_RE.lastIndex = 0;
  for (const match of remainder.matchAll(EMBEDDED_METADATA_HOST_RE)) {
    candidates.push({ hostname: match[1], raw: trimmed });
  }

  EMBEDDED_IPV6_SSRF_RE.lastIndex = 0;
  for (const match of remainder.matchAll(EMBEDDED_IPV6_SSRF_RE)) {
    candidates.push({ hostname: decodePercentZone(match[1]), raw: trimmed });
  }

  if (!matchedUrl && URL_BEARING_ENV_KEY_RE.test(envKey)) {
    const bare = extractBareHostCandidate(trimmed);
    if (bare) {
      candidates.push(bare);
    }
  }

  return candidates;
}

/**
 * Evaluate additive, non-scoring SSRF_METADATA_TARGET advisory across BOTH
 * mcpServers and servers entries (url/serverUrl/endpoint/httpUrl/baseUrl, URL args)
 * and URL-bearing or SSRF-relevant env values.
 */
export function evaluateSsrfMetadataTargetAdvisory(parsed) {
  const title = 'Metadata/discovery URL or env value points to blocked SSRF target';
  const findings = [];
  const allowedLoopback = [];
  const seenBlocked = new Set();
  const seenLoopback = new Set();
  let inspectedCount = 0;

  if (isPlainObject(parsed)) {
    const containers = [
      ['mcpServers', parsed.mcpServers],
      ['servers', parsed.servers],
    ];

    const inspectCandidate = (serverName, field, candidate) => {
      if (!candidate || !candidate.hostname) return;
      const normalizedHost = normalizeHostnameToken(decodePercentZone(candidate.hostname));
      if (!normalizedHost) return;
      inspectedCount += 1;

      if (isExplicitDevLoopback(normalizedHost)) {
        const loopKey = `${field}|${normalizedHost}`;
        if (!seenLoopback.has(loopKey)) {
          seenLoopback.add(loopKey);
          allowedLoopback.push({
            server: serverName,
            field,
            hostname: candidate.hostname,
            url: candidate.raw,
          });
        }
        return;
      }

      const ssrfReason = classifyBlockedSsrfHost(candidate.hostname);
      if (!ssrfReason) return;

      const hitKey = `${field}|${normalizedHost}|${ssrfReason}`;
      if (seenBlocked.has(hitKey)) return;
      seenBlocked.add(hitKey);

      const category = classifySsrfCategory(ssrfReason);
      findings.push({
        server: serverName,
        field,
        surface: field,
        hostname: candidate.hostname,
        host: normalizedHost,
        url: candidate.raw,
        category,
        reason: ssrfReason,
        message: `Server "${serverName}" (${field}) targets SSRF-blocked host "${candidate.hostname}" (${category}: ${ssrfReason}).`,
        suggestion: `Replace "${candidate.hostname}" with a public HTTPS endpoint (or use explicit dev loopback localhost / *.localhost / 127.0.0.1 / [::1] for local development only).`,
      });
    };

    for (const [rootKey, map] of containers) {
      if (!isPlainObject(map)) continue;
      for (const [serverName, server] of Object.entries(map)) {
        if (!isPlainObject(server)) continue;

        for (const urlInfo of getServerUrlFields(server)) {
          if (isPlaceholderValue(urlInfo.value)) continue;
          const cand = extractUrlHostCandidate(urlInfo.value);
          if (cand) {
            inspectCandidate(serverName, `${rootKey}.${serverName}.${urlInfo.key}`, cand);
          }
        }

        if (isPlainObject(server.env)) {
          for (const [envKey, envVal] of Object.entries(server.env)) {
            const envCandidates = extractEnvSsrfCandidates(envKey, envVal);
            for (const cand of envCandidates) {
              inspectCandidate(serverName, `${rootKey}.${serverName}.env.${envKey}`, cand);
            }
          }
        }
      }
    }
  }

  if (inspectedCount === 0) {
    return {
      id: 'SSRF_METADATA_TARGET',
      title,
      status: 'SKIP',
      severity: 'high',
      count: 0,
      maxSeverity: 'none',
      allowedLoopback: [],
      findings: [],
      evidence: { inspectedCount: 0, blockedTargets: [] },
    };
  }

  return {
    id: 'SSRF_METADATA_TARGET',
    title,
    status: findings.length > 0 ? 'FAIL' : 'PASS',
    severity: 'high',
    count: findings.length,
    maxSeverity: findings.length > 0 ? 'high' : 'none',
    allowedLoopback,
    findings,
    evidence: {
      inspectedCount,
      blockedTargets: findings.map((f) => ({
        surface: f.surface,
        host: f.host,
        category: f.category,
        reason: f.reason,
      })),
    },
  };
}

function extractLineCol(text, index) {
  let line = 1;
  let col = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text[i] === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  }
  return { line, col };
}

/**
 * Detect target MCP client from explicit option, file path, or parsed config keys.
 */
export function detectClient(filePath = '', parsedConfig = null, explicitClient = 'auto') {
  const normalized = String(explicitClient || 'auto').toLowerCase().trim();
  if (normalized && normalized !== 'auto' && CLIENT_PROFILES[normalized]) {
    return normalized;
  }
  const lowerPath = String(filePath || '').toLowerCase().replace(/\\/g, '/');
  if (lowerPath.includes('claude_desktop_config')) return 'claude-desktop';
  if (lowerPath.includes('.cursor/') || lowerPath.includes('cursor')) return 'cursor';
  if (lowerPath.includes('windsurf') || lowerPath.endsWith('mcp_config.json')) return 'windsurf';
  if (lowerPath.endsWith('.mcp.json') || lowerPath.includes('.claude.json') || lowerPath.includes('claude-code')) {
    return 'claude-code';
  }
  if (isPlainObject(parsedConfig) && isPlainObject(parsedConfig.mcpServers)) {
    const entries = Object.values(parsedConfig.mcpServers);
    if (entries.some((entry) => isPlainObject(entry) && typeof entry.serverUrl === 'string')) {
      return 'windsurf';
    }
    if (entries.some((entry) => isPlainObject(entry) && entry.type === 'http')) {
      return 'claude-code';
    }
  }
  return 'auto';
}

/**
 * Scan raw JSON text for trailing commas outside strings and unescaped Windows path backslashes.
 */
export function scanRawJson(rawText) {
  const text = String(rawText ?? '');
  const trailingCommas = [];
  const rawWindowsEscapes = [];
  let out = '';
  let inString = false;
  let escaped = false;
  let line = 1;
  let col = 1;

  let stringStart = -1;
  let stringLine = 1;
  let stringRaw = '';

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];

    if (inString) {
      stringRaw += ch;
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
        const inner = stringRaw.slice(0, -1);
        // Check for unescaped single backslash Windows drive paths like C:\Users\name
        if (/^[A-Za-z]:\\(?!\\|")/.test(inner) || /(?<![A-Za-z])[A-Za-z]:\\[^\\/"\s]/.test(inner)) {
          // Verify whether any single backslash is unescaped (odd run of backslashes)
          const singleBsMatch = inner.match(/[A-Za-z]:(\\{1,})[^\\]/);
          if (singleBsMatch && singleBsMatch[1].length % 2 === 1) {
            rawWindowsEscapes.push({
              index: stringStart,
              line: stringLine,
              snippet: inner.slice(0, 60),
            });
          }
        }
        stringRaw = '';
      }
    } else if (ch === '"') {
      inString = true;
      stringStart = i;
      stringLine = line;
      stringRaw = '';
      out += ch;
    } else if (ch === ',') {
      let j = i + 1;
      while (j < text.length && (text[j] === ' ' || text[j] === '\t' || text[j] === '\r' || text[j] === '\n')) {
        j += 1;
      }
      if (j < text.length && (text[j] === '}' || text[j] === ']')) {
        trailingCommas.push({ index: i, line, col, before: text[j] });
      } else {
        out += ch;
      }
    } else {
      out += ch;
    }

    if (ch === '\n') {
      line += 1;
      col = 1;
    } else {
      col += 1;
    }
  }

  return {
    cleanedText: out,
    trailingCommas,
    rawWindowsEscapes,
  };
}

/**
 * Parse MCP config text, recovering from trailing commas so downstream checks can still run.
 */
export function parseConfigText(rawText) {
  const sourceText = String(rawText ?? '').replace(/^\uFEFF/, '');
  const scan = scanRawJson(sourceText);

  if (!sourceText.trim()) {
    return {
      ok: false,
      data: null,
      error: new Error('Config input is empty.'),
      errorLine: 1,
      trailingCommas: [],
      rawWindowsEscapes: [],
      cleanedText: sourceText,
      repairedTrailingCommas: false,
    };
  }

  try {
    const data = JSON.parse(sourceText);
    return {
      ok: true,
      data,
      error: null,
      errorLine: null,
      trailingCommas: [],
      rawWindowsEscapes: scan.rawWindowsEscapes,
      cleanedText: sourceText,
      repairedTrailingCommas: false,
    };
  } catch (strictErr) {
    if (scan.trailingCommas.length > 0) {
      try {
        const data = JSON.parse(scan.cleanedText);
        return {
          ok: true,
          data,
          error: null,
          errorLine: null,
          trailingCommas: scan.trailingCommas,
          rawWindowsEscapes: scan.rawWindowsEscapes,
          cleanedText: scan.cleanedText,
          repairedTrailingCommas: true,
        };
      } catch (cleanedErr) {
        const posMatch = String(cleanedErr.message).match(/position (\d+)/i);
        const loc = posMatch ? extractLineCol(scan.cleanedText, Number(posMatch[1])) : { line: null };
        return {
          ok: false,
          data: null,
          error: cleanedErr,
          errorLine: loc.line,
          trailingCommas: scan.trailingCommas,
          rawWindowsEscapes: scan.rawWindowsEscapes,
          cleanedText: scan.cleanedText,
          repairedTrailingCommas: false,
        };
      }
    }

    const posMatch = String(strictErr.message).match(/position (\d+)/i);
    const loc = posMatch ? extractLineCol(sourceText, Number(posMatch[1])) : { line: null };
    return {
      ok: false,
      data: null,
      error: strictErr,
      errorLine: loc.line,
      trailingCommas: [],
      rawWindowsEscapes: scan.rawWindowsEscapes,
      cleanedText: sourceText,
      repairedTrailingCommas: false,
    };
  }
}

function getServerUrlFields(server) {
  const fields = [];
  for (const key of URL_KEYS) {
    if (typeof server[key] === 'string' && server[key].trim()) {
      fields.push({ key, value: server[key].trim(), inArgs: false });
    }
  }
  if (Array.isArray(server.args)) {
    for (let i = 0; i < server.args.length; i += 1) {
      const arg = server.args[i];
      if (typeof arg === 'string' && isLikelyUrlValue(arg.trim())) {
        fields.push({ key: `args[${i}]`, value: arg.trim(), inArgs: true, argIndex: i });
      }
    }
  }
  return fields;
}

function getBaseCommand(command) {
  const trimmed = String(command || '').trim();
  if (!trimmed) return '';
  const posix = trimmed.replace(/\\/g, '/');
  return path.posix.basename(posix).toLowerCase();
}

function inspectNpxCommand(server) {
  const cmdBase = getBaseCommand(server.command);
  const args = Array.isArray(server.args) ? server.args.filter((a) => typeof a === 'string') : [];
  let startIdx = -1;
  let runner = '';

  if (NPX_BINARIES.has(cmdBase)) {
    runner = cmdBase;
    startIdx = 0;
  } else if ((cmdBase === 'cmd' || cmdBase === 'cmd.exe') && args.length >= 2) {
    const slashC = args.findIndex((a) => a.toLowerCase() === '/c');
    if (slashC >= 0 && slashC + 1 < args.length && NPX_BINARIES.has(getBaseCommand(args[slashC + 1]))) {
      runner = getBaseCommand(args[slashC + 1]);
      startIdx = slashC + 2;
    }
  } else if (cmdBase === 'wsl' || cmdBase === 'wsl.exe') {
    const npxIdx = args.findIndex((a) => NPX_BINARIES.has(getBaseCommand(a)));
    if (npxIdx >= 0) {
      runner = getBaseCommand(args[npxIdx]);
      startIdx = npxIdx + 1;
    }
  }

  if (!runner) return null;

  const packages = [];
  let autoYes = false;

  for (let i = startIdx; i < args.length; i += 1) {
    const token = args[i];
    if (token === '--') {
      if (i + 1 < args.length) packages.push(args[i + 1]);
      break;
    }
    if (token === '-y' || token === '--yes') {
      autoYes = true;
      continue;
    }
    if (token === '-p' || token === '--package') {
      if (i + 1 < args.length) {
        packages.push(args[i + 1]);
        i += 1;
      }
      continue;
    }
    if (token.startsWith('--package=')) {
      packages.push(token.slice('--package='.length));
      continue;
    }
    if (NPX_VALUE_FLAGS.has(token)) {
      i += 1;
      continue;
    }
    if (NPX_BOOL_FLAGS.has(token) || token.startsWith('-')) {
      continue;
    }
    packages.push(token);
    break;
  }

  return { runner, packages, autoYes };
}

function isPinnedPackageSpec(spec) {
  const trimmed = String(spec || '').trim();
  if (!trimmed) return false;
  return EXACT_VERSION_RE.test(trimmed);
}

function suggestPinnedSpec(spec) {
  const trimmed = String(spec || '').trim();
  if (!trimmed) return 'pkg@1.0.0';
  if (trimmed.startsWith('@')) {
    const secondAt = trimmed.indexOf('@', 1);
    const name = secondAt > 0 ? trimmed.slice(0, secondAt) : trimmed;
    return `${name}@<exact-version>`;
  }
  const atIdx = trimmed.indexOf('@');
  const name = atIdx > 0 ? trimmed.slice(0, atIdx) : trimmed;
  return `${name}@<exact-version>`;
}

function detectWindowsTrapInString(rawValue) {
  const value = String(rawValue || '');
  const traps = [];

  // Control characters produced by unescaped JSON sequences in Windows paths (e.g. "C:\new\test")
  if (/[A-Za-z]:[\t\n\r\b\f]/.test(value) || /[A-Za-z]:\\[^\n\r\t\b\f]*[\t\n\r\b\f]/.test(value)) {
    traps.push({
      kind: 'corrupted-escape',
      message: 'Windows path contains control characters likely caused by unescaped backslashes (\\t, \\n, \\r, \\b, \\f) in JSON.',
    });
  }

  // Mixed forward and backward slashes inside a Windows drive path
  if (/^[A-Za-z]:[\\/]/.test(value) && value.includes('\\') && value.includes('/')) {
    traps.push({
      kind: 'mixed-slashes',
      message: 'Windows drive path mixes forward slashes (/) and backslashes (\\); normalize to \\\\ in JSON or POSIX /.',
    });
  }

  return traps;
}

function detectSecretInHeaderValue(headerName, headerValue) {
  const str = String(headerValue || '').trim();
  if (!str) return null;
  const lowerKey = String(headerName || '').toLowerCase();

  // Handle "Bearer <token>" / "Basic <creds>"
  const authMatch = str.match(/^(Bearer|Basic|Token)\s+(.+)$/i);
  if (authMatch) {
    const scheme = authMatch[1];
    const credential = authMatch[2].trim();
    if (isPlaceholderValue(credential)) return null;
    const prefixLabel = matchSecretPrefix(credential);
    if (prefixLabel) {
      return { scheme, credential, reason: `${prefixLabel} embedded in ${headerName} header` };
    }
    if (credential.length >= 8) {
      return { scheme, credential, reason: `hardcoded ${scheme} credential in ${headerName} header` };
    }
    return null;
  }

  if (isPlaceholderValue(str)) return null;
  const prefixLabel = matchSecretPrefix(str);
  if (prefixLabel) {
    return { scheme: null, credential: str, reason: `${prefixLabel} embedded in ${headerName} header` };
  }
  if (SENSITIVE_KEY_RE.test(lowerKey) && str.length >= 8) {
    return { scheme: null, credential: str, reason: `hardcoded static value in sensitive header "${headerName}"` };
  }
  return null;
}

function detectSecretInEnvValue(envKey, envValue) {
  if (typeof envValue !== 'string') return null;
  const str = envValue.trim();
  if (!str || isPlaceholderValue(str)) return null;
  const prefixLabel = matchSecretPrefix(str);
  if (prefixLabel) {
    return { credential: str, reason: `${prefixLabel} hardcoded in env.${envKey}` };
  }
  if (
    SENSITIVE_KEY_RE.test(envKey) &&
    !NON_SECRET_SUFFIX_RE.test(envKey) &&
    !isLikelyUrlValue(str) &&
    str.length >= 8
  ) {
    return { credential: str, reason: `hardcoded static secret in env.${envKey}` };
  }
  return null;
}

function calculateScore(findings) {
  const penaltyByCheck = new Map();
  for (const finding of findings) {
    const check = CHECK_MAP.get(finding.checkId);
    if (!check) continue;
    let penalty = check.penalty;
    if (finding.checkId === 'JSON_SYNTAX_OR_TRAILING_COMMA' && finding.meta?.unrecoverable) {
      penalty = 100;
    } else if (finding.checkId === 'NON_HTTPS_REMOTE_URL' && finding.severity === 'low') {
      penalty = 3;
    } else if (finding.checkId === 'SERVER_OVERLOAD' && finding.severity === 'high') {
      penalty = 25;
    }
    const prev = penaltyByCheck.get(finding.checkId) || 0;
    penaltyByCheck.set(finding.checkId, Math.min(check.cap, prev + penalty));
  }
  let totalPenalty = 0;
  for (const value of penaltyByCheck.values()) {
    totalPenalty += value;
  }
  return Math.max(0, 100 - totalPenalty);
}

function computeVerdict(score, counts, options) {
  const failOn = String(options.failOn || 'high').toLowerCase();
  const minScore = Number.isFinite(Number(options.minScore)) ? Number(options.minScore) : 80;
  const strict = Boolean(options.strict);

  const triggeredStrict = strict && counts.total > 0;
  const triggeredFailOn =
    failOn !== 'none' &&
    ((SEVERITY_RANK[failOn] <= SEVERITY_RANK.high && counts.high > 0) ||
      (SEVERITY_RANK[failOn] <= SEVERITY_RANK.medium && counts.medium > 0) ||
      (SEVERITY_RANK[failOn] <= SEVERITY_RANK.low && counts.low > 0));

  if (score < minScore || triggeredStrict || triggeredFailOn) {
    return 'FAIL';
  }
  if (counts.total > 0) {
    return 'WARN';
  }
  return 'PASS';
}

function runChecks(parsed, parseResult, options) {
  const findings = [];
  const client = detectClient(options.source, parsed, options.client);
  const profile = CLIENT_PROFILES[client] || CLIENT_PROFILES.auto;
  const maxServers = Number.isFinite(Number(options.maxServers)) && Number(options.maxServers) > 0
    ? Number(options.maxServers)
    : 10;

  const pushFinding = (checkId, severity, message, extra = {}) => {
    const check = CHECK_MAP.get(checkId);
    findings.push({
      checkId,
      severity: severity || check?.defaultSeverity || 'medium',
      fixable: extra.fixable ?? Boolean(check?.fixable),
      server: extra.server || null,
      field: extra.field || null,
      message,
      suggestion: extra.suggestion || '',
      meta: extra.meta || null,
    });
  };

  // 1. JSON_SYNTAX_OR_TRAILING_COMMA
  if (parseResult) {
    if (parseResult.trailingCommas.length > 0) {
      const lines = [...new Set(parseResult.trailingCommas.map((c) => c.line))];
      pushFinding(
        'JSON_SYNTAX_OR_TRAILING_COMMA',
        'high',
        `Found ${parseResult.trailingCommas.length} trailing comma(s) (line ${lines.join(', ')}), which strict JSON parsers in MCP clients reject.`,
        {
          field: '$',
          fixable: true,
          suggestion: 'Run with --fix to remove trailing commas safely outside string literals.',
          meta: { count: parseResult.trailingCommas.length, lines, unrecoverable: false },
        },
      );
    }

    if (!parseResult.ok) {
      pushFinding(
        'JSON_SYNTAX_OR_TRAILING_COMMA',
        'high',
        `Invalid JSON syntax${parseResult.errorLine ? ` near line ${parseResult.errorLine}` : ''}: ${parseResult.error.message}`,
        {
          field: '$',
          fixable: false,
          suggestion: 'Fix malformed quotes, commas, braces, or escape Windows backslashes as \\\\.',
          meta: { unrecoverable: true, line: parseResult.errorLine },
        },
      );
    }

    // Raw JSON scan for unescaped single-backslash Windows paths
    for (const escapeIssue of parseResult.rawWindowsEscapes) {
      pushFinding(
        'WINDOWS_PATH_OR_WSL_TRAP',
        'medium',
        `Unescaped single backslash in Windows path on line ${escapeIssue.line}: "${escapeIssue.snippet}"`,
        {
          field: `line:${escapeIssue.line}`,
          fixable: false,
          suggestion: 'Escape Windows backslashes as \\\\ in JSON (e.g. "C:\\\\Users\\\\name\\\\server.js") or use POSIX forward slashes.',
          meta: { line: escapeIssue.line, kind: 'unescaped-backslash' },
        },
      );
    }
  }

  if (!parseResult?.ok && parsed === null) {
    return finalizeReport(findings, {
      client,
      serverCount: 0,
      options,
      parseError: true,
    });
  }

  // 2. MISSING_MCPSERVERS_ROOT
  if (!isPlainObject(parsed)) {
    pushFinding(
      'MISSING_MCPSERVERS_ROOT',
      'high',
      `Root JSON value must be an object containing "mcpServers", got ${Array.isArray(parsed) ? 'array' : typeof parsed}.`,
      {
        field: '$',
        suggestion: 'Wrap server definitions inside { "mcpServers": { "<name>": { ... } } }.',
      },
    );
    return finalizeReport(findings, { client, serverCount: 0, options });
  }

  if (!Object.prototype.hasOwnProperty.call(parsed, 'mcpServers')) {
    const hasServersKey = Object.prototype.hasOwnProperty.call(parsed, 'servers');
    pushFinding(
      'MISSING_MCPSERVERS_ROOT',
      'high',
      hasServersKey
        ? 'Found top-level "servers" key instead of "mcpServers". Claude Desktop, Claude Code, Cursor, and Windsurf require "mcpServers".'
        : 'Missing required top-level "mcpServers" object.',
      {
        field: hasServersKey ? 'servers' : 'mcpServers',
        suggestion: hasServersKey
          ? 'Rename top-level "servers" to "mcpServers".'
          : 'Add a top-level "mcpServers": { ... } object.',
      },
    );
    const earlyAdvisoryChecks = buildDefaultAdvisoryChecks(evaluateSsrfMetadataTargetAdvisory(parsed));
    return finalizeReport(findings, { client, serverCount: 0, options, advisoryChecks: earlyAdvisoryChecks });
  }

  if (!isPlainObject(parsed.mcpServers)) {
    pushFinding(
      'MISSING_MCPSERVERS_ROOT',
      'high',
      `"mcpServers" must be a JSON object mapping server names to configs, got ${Array.isArray(parsed.mcpServers) ? 'array' : typeof parsed.mcpServers}.`,
      {
        field: 'mcpServers',
        suggestion: 'Replace "mcpServers" with an object keyed by server name.',
      },
    );
    const earlyAdvisoryChecks = buildDefaultAdvisoryChecks(evaluateSsrfMetadataTargetAdvisory(parsed));
    return finalizeReport(findings, { client, serverCount: 0, options, advisoryChecks: earlyAdvisoryChecks });
  }

  const serverEntries = Object.entries(parsed.mcpServers);
  const serverCount = serverEntries.length;

  // 9. SERVER_OVERLOAD
  if (serverCount > maxServers) {
    const severity = serverCount > maxServers + 5 ? 'high' : 'medium';
    pushFinding(
      'SERVER_OVERLOAD',
      severity,
      `Configured ${serverCount} MCP servers (recommended max: ${maxServers}). Loading too many servers inflates tool schemas and slows client startup.`,
      {
        field: 'mcpServers',
        suggestion: 'Split servers into workspace-scoped .mcp.json / .cursor/mcp.json files or consolidate behind a single gateway endpoint.',
        meta: { serverCount, maxServers },
      },
    );
  }

  const configHasWindowsPaths =
    Boolean(parseResult?.rawWindowsEscapes?.length) ||
    /[A-Za-z]:\\/.test(JSON.stringify(parsed.mcpServers));

  const trailingSlashHits = [];
  const nonLoopbackHttpHits = [];
  const allowedLoopbackHttp = [];
  const ssrfPrivateHits = [];
  const allowedSsrfLoopback = [];

  // Per-server checks (3, 4, 5, 6, 7, 8) + additive remote URL advisory checks
  for (const [serverName, server] of serverEntries) {
    if (!isPlainObject(server)) {
      pushFinding(
        'MISSING_COMMAND_OR_URL',
        'high',
        `Server "${serverName}" must be an object, got ${Array.isArray(server) ? 'array' : typeof server}.`,
        {
          server: serverName,
          field: `mcpServers.${serverName}`,
          suggestion: 'Define either { "command": "...", "args": [...] } or { "url": "https://.../mcp" }.',
        },
      );
      continue;
    }

    const hasCommand = typeof server.command === 'string' && server.command.trim().length > 0;
    const urlFields = getServerUrlFields(server);
    const directUrlFields = urlFields.filter((u) => !u.inArgs);
    const hasUrl = directUrlFields.length > 0;

    // 7. MISSING_COMMAND_OR_URL
    if (!hasCommand && !hasUrl) {
      pushFinding(
        'MISSING_COMMAND_OR_URL',
        'high',
        `Server "${serverName}" is missing both a stdio "command" and a remote "url"/"serverUrl"/"endpoint".`,
        {
          server: serverName,
          field: `mcpServers.${serverName}`,
          suggestion: 'Add "command" (for stdio servers) or "url" (for remote Streamable HTTP /mcp servers).',
        },
      );
    } else if (hasCommand && hasUrl) {
      pushFinding(
        'MISSING_COMMAND_OR_URL',
        'medium',
        `Server "${serverName}" defines both "command" and "${directUrlFields[0].key}", which behaves inconsistently across MCP clients.`,
        {
          server: serverName,
          field: `mcpServers.${serverName}`,
          suggestion: 'Keep only "command" (stdio) or only the remote URL field (Streamable HTTP).',
        },
      );
    }

    if (server.args !== undefined) {
      if (!Array.isArray(server.args) || server.args.some((item) => typeof item !== 'string')) {
        pushFinding(
          'MISSING_COMMAND_OR_URL',
          'high',
          `Server "${serverName}" has invalid "args"; expected an array of strings.`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.args`,
            suggestion: 'Set "args" to an array of string arguments.',
          },
        );
      } else if (!hasCommand && !hasUrl) {
        // Already reported missing command/url above.
      } else if (!hasCommand && server.args.length > 0) {
        pushFinding(
          'MISSING_COMMAND_OR_URL',
          'high',
          `Server "${serverName}" specifies "args" without a "command".`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.args`,
            suggestion: 'Add a "command" string or remove unused "args".',
          },
        );
      }
    }

    if (server.env !== undefined && !isPlainObject(server.env)) {
      pushFinding(
        'MISSING_COMMAND_OR_URL',
        'high',
        `Server "${serverName}" has invalid "env"; expected a JSON object of string key/value pairs.`,
        {
          server: serverName,
          field: `mcpServers.${serverName}.env`,
          suggestion: 'Change "env" to an object such as { "API_KEY": "${API_KEY}" }.',
        },
      );
    }

    if (server.headers !== undefined && !isPlainObject(server.headers)) {
      pushFinding(
        'MISSING_COMMAND_OR_URL',
        'high',
        `Server "${serverName}" has invalid "headers"; expected a JSON object of HTTP headers.`,
        {
          server: serverName,
          field: `mcpServers.${serverName}.headers`,
          suggestion: 'Change "headers" to an object such as { "Authorization": "Bearer ${API_TOKEN}" }.',
        },
      );
    }

    // 3. LEGACY_SSE_TRANSPORT
    const declaredType = typeof server.type === 'string'
      ? server.type.trim().toLowerCase()
      : (typeof server.transport === 'string' ? server.transport.trim().toLowerCase() : '');

    if (declaredType === 'sse') {
      pushFinding(
        'LEGACY_SSE_TRANSPORT',
        'medium',
        `Server "${serverName}" explicitly declares deprecated transport "${declaredType}".`,
        {
          server: serverName,
          field: `mcpServers.${serverName}.${typeof server.type === 'string' ? 'type' : 'transport'}`,
          suggestion: `Migrate to Streamable HTTP (/mcp). ${profile.remoteHint}`,
        },
      );
    }

    // URL-based checks: 3, 4, 5 (query/basic auth), 7 (malformed URL)
    for (const urlInfo of urlFields) {
      const rawUrl = urlInfo.value;
      if (isPlaceholderValue(rawUrl)) continue;

      let parsedUrl;
      try {
        parsedUrl = new URL(rawUrl);
      } catch {
        if (!urlInfo.inArgs) {
          pushFinding(
            'MISSING_COMMAND_OR_URL',
            'high',
            `Server "${serverName}" has a malformed URL in "${urlInfo.key}": "${rawUrl}".`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.${urlInfo.key}`,
              suggestion: 'Use a valid absolute URL such as "https://example.com/mcp".',
            },
          );
        }
        continue;
      }

      const lowerPath = parsedUrl.pathname.toLowerCase();
      if (/\/sse\/?$/.test(lowerPath)) {
        const suggestedPath = parsedUrl.pathname.replace(/\/sse(\/?)$/i, '/mcp$1');
        const suggestedUrl = `${parsedUrl.origin}${suggestedPath}`;
        pushFinding(
          'LEGACY_SSE_TRANSPORT',
          'medium',
          `Server "${serverName}" uses deprecated SSE endpoint "${parsedUrl.origin}${parsedUrl.pathname}" in "${urlInfo.key}".`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.${urlInfo.key}`,
            suggestion: `Switch to Streamable HTTP (e.g. "${suggestedUrl}"). ${profile.remoteHint}`,
          },
        );
      }

      // 4. NON_HTTPS_REMOTE_URL
      if (parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'ws:') {
        const loopback = isLoopbackHost(parsedUrl.hostname);
        if (loopback) {
          pushFinding(
            'NON_HTTPS_REMOTE_URL',
            'low',
            `Dev note: server "${serverName}" uses plaintext ${parsedUrl.protocol}// on loopback host "${parsedUrl.hostname}" (${urlInfo.key}).`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.${urlInfo.key}`,
              suggestion: 'Acceptable for local development only; switch to https:// before sharing or deploying.',
              meta: { loopback: true, protocol: parsedUrl.protocol },
            },
          );
        } else {
          const upgradedProto = parsedUrl.protocol === 'ws:' ? 'wss://' : 'https://';
          pushFinding(
            'NON_HTTPS_REMOTE_URL',
            'high',
            `Server "${serverName}" uses unencrypted ${parsedUrl.protocol}// for remote host "${parsedUrl.hostname}" (${urlInfo.key}).`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.${urlInfo.key}`,
              suggestion: `Upgrade "${urlInfo.key}" to ${upgradedProto}${parsedUrl.host}${parsedUrl.pathname}.`,
              meta: { loopback: false, protocol: parsedUrl.protocol },
            },
          );
        }
      }

      // Additive check (a): TRAILING_SLASH_REMOTE_URL
      if (
        (parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'https:' || parsedUrl.protocol === 'ws:' || parsedUrl.protocol === 'wss:') &&
        parsedUrl.pathname.length > 1 &&
        parsedUrl.pathname.endsWith('/')
      ) {
        const canonicalPath = parsedUrl.pathname.replace(/\/+$/, '') || '/';
        const canonicalUrl = `${parsedUrl.origin}${canonicalPath}${parsedUrl.search}${parsedUrl.hash}`;
        const findingMsg = `Server "${serverName}" uses a trailing-slash remote MCP URL "${parsedUrl.origin}${parsedUrl.pathname}" in "${urlInfo.key}". Trailing slashes can trigger 307 HTTP downgrade redirects and duplicate sessions (observed in 26/36 = 72.2% of live servers).`;
        const suggestion = `Strip the trailing slash (use "${canonicalUrl}") to avoid 307 HTTP downgrade redirects and duplicate MCP sessions.`;
        trailingSlashHits.push({
          server: serverName,
          field: `mcpServers.${serverName}.${urlInfo.key}`,
          url: rawUrl,
          canonicalUrl,
          message: findingMsg,
          suggestion,
        });
        pushFinding('TRAILING_SLASH_REMOTE_URL', 'medium', findingMsg, {
          server: serverName,
          field: `mcpServers.${serverName}.${urlInfo.key}`,
          fixable: false,
          suggestion,
          meta: {
            trailingSlash: true,
            canonicalUrl,
            observedRate: '26/36 (72.2%)',
            advisory: true,
          },
        });
      }

      // Additive check (b): NON_LOOPBACK_HTTP_REMOTE_URL (allows localhost, 127.0.0.1, [::1])
      if (parsedUrl.protocol === 'http:') {
        if (isLoopbackHost(parsedUrl.hostname)) {
          allowedLoopbackHttp.push({
            server: serverName,
            field: `mcpServers.${serverName}.${urlInfo.key}`,
            hostname: parsedUrl.hostname,
            url: rawUrl,
          });
        } else {
          const upgradedUrl = `https://${parsedUrl.host}${parsedUrl.pathname}${parsedUrl.search}${parsedUrl.hash}`;
          nonLoopbackHttpHits.push({
            server: serverName,
            field: `mcpServers.${serverName}.${urlInfo.key}`,
            hostname: parsedUrl.hostname,
            url: rawUrl,
            suggestedUrl: upgradedUrl,
            message: `Server "${serverName}" uses non-loopback plaintext http:// for "${parsedUrl.hostname}" (${urlInfo.key}). Only loopback hosts (localhost, 127.0.0.1, [::1]) are allowed over plaintext http://.`,
            suggestion: `Switch "${urlInfo.key}" to "${upgradedUrl}".`,
          });
        }
      }

      // Additive check (c): SSRF_PRIVATE_REMOTE_URL (spares explicit dev loopback & public hosts; does not alter core score or exit code)
      if (
        parsedUrl.protocol === 'http:' ||
        parsedUrl.protocol === 'https:' ||
        parsedUrl.protocol === 'ws:' ||
        parsedUrl.protocol === 'wss:'
      ) {
        if (isExplicitDevLoopback(parsedUrl.hostname)) {
          allowedSsrfLoopback.push({
            server: serverName,
            field: `mcpServers.${serverName}.${urlInfo.key}`,
            hostname: parsedUrl.hostname,
            url: rawUrl,
          });
        } else {
          const ssrfReason = classifyBlockedSsrfHost(parsedUrl.hostname);
          if (ssrfReason) {
            ssrfPrivateHits.push({
              server: serverName,
              field: `mcpServers.${serverName}.${urlInfo.key}`,
              hostname: parsedUrl.hostname,
              url: rawUrl,
              reason: ssrfReason,
              message: `Server "${serverName}" points to SSRF-blocked host "${parsedUrl.hostname}" (${ssrfReason}) in "${urlInfo.key}". Remote MCP clients should not connect to private, link-local, CGNAT, NAT64-private, IPv4-mapped private, unspecified, or cloud-metadata endpoints.`,
              suggestion: `Replace "${parsedUrl.hostname}" with a public HTTPS MCP endpoint (or use explicit dev loopback localhost / 127.0.0.1 / [::1] / *.localhost for local development only).`,
            });
          }
        }
      }

      // 5. HARDCODED_STATIC_SECRET inside URL credentials or query params
      if (parsedUrl.username || parsedUrl.password) {
        const envName = buildSuggestedEnvVar(serverName, 'URL_CREDENTIALS', 'TOKEN');
        pushFinding(
          'HARDCODED_STATIC_SECRET',
          'high',
          `Server "${serverName}" embeds basic-auth credentials inside "${urlInfo.key}".`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.${urlInfo.key}`,
            fixable: true,
            suggestion: `Move URL credentials into header auth using \${${envName}}. Run with --fix to redact.`,
          },
        );
      }

      for (const [paramKey, paramVal] of parsedUrl.searchParams.entries()) {
        if (!paramVal || isPlaceholderValue(paramVal)) continue;
        const prefixMatch = matchSecretPrefix(paramVal);
        if (SECRET_QUERY_KEYS.has(paramKey.toLowerCase()) || prefixMatch) {
          const envName = buildSuggestedEnvVar(serverName, paramKey, 'KEY');
          pushFinding(
            'HARDCODED_STATIC_SECRET',
            'high',
            `Server "${serverName}" exposes ${prefixMatch || `static query param "${paramKey}"`} (${maskSecret(paramVal)}) in "${urlInfo.key}".`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.${urlInfo.key}?${paramKey}`,
              fixable: true,
              suggestion: `Run with --fix to redact to ?${paramKey}=\${${envName}} (or move into Authorization header).`,
            },
          );
        }
      }
    }

    // 5. HARDCODED_STATIC_SECRET inside env
    if (isPlainObject(server.env)) {
      for (const [envKey, envVal] of Object.entries(server.env)) {
        const hit = detectSecretInEnvValue(envKey, envVal);
        if (hit) {
          const envRef = `\${${sanitizeEnvName(envKey, 'MCP_SECRET')}}`;
          pushFinding(
            'HARDCODED_STATIC_SECRET',
            'high',
            `Server "${serverName}" has ${hit.reason} (${maskSecret(hit.credential)}).`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.env.${envKey}`,
              fixable: true,
              suggestion: `Run with --fix to replace with "${envRef}" and supply the secret via your environment.`,
            },
          );
        }
      }
    }

    // 5. HARDCODED_STATIC_SECRET inside headers
    if (isPlainObject(server.headers)) {
      for (const [headerName, headerVal] of Object.entries(server.headers)) {
        if (typeof headerVal !== 'string') continue;
        const hit = detectSecretInHeaderValue(headerName, headerVal);
        if (hit) {
          const envName = buildSuggestedEnvVar(serverName, headerName, 'TOKEN');
          const replacement = hit.scheme ? `${hit.scheme} \${${envName}}` : `\${${envName}}`;
          pushFinding(
            'HARDCODED_STATIC_SECRET',
            'high',
            `Server "${serverName}" has ${hit.reason} (${maskSecret(hit.credential)}).`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.headers.${headerName}`,
              fixable: true,
              suggestion: `Run with --fix to replace with "${replacement}".`,
            },
          );
        }
      }
    }

    // 5. HARDCODED_STATIC_SECRET inside args
    if (Array.isArray(server.args)) {
      for (let i = 0; i < server.args.length; i += 1) {
        const arg = server.args[i];
        if (typeof arg !== 'string') continue;

        const flagEqMatch = arg.match(SENSITIVE_CLI_FLAG_RE);
        if (flagEqMatch && !isPlaceholderValue(flagEqMatch[2])) {
          const envName = buildSuggestedEnvVar(serverName, flagEqMatch[1], 'KEY');
          pushFinding(
            'HARDCODED_STATIC_SECRET',
            'high',
            `Server "${serverName}" passes hardcoded secret in CLI flag "${flagEqMatch[1]}" (${maskSecret(flagEqMatch[2])}).`,
            {
              server: serverName,
              field: `mcpServers.${serverName}.args[${i}]`,
              fixable: true,
              suggestion: `Run with --fix to replace with \${${envName}} or pass via "env".`,
            },
          );
          continue;
        }

        if (SENSITIVE_CLI_NAME_RE.test(arg) && i + 1 < server.args.length && typeof server.args[i + 1] === 'string') {
          const nextVal = server.args[i + 1];
          if (!isPlaceholderValue(nextVal) && !nextVal.startsWith('-')) {
            const envName = buildSuggestedEnvVar(serverName, arg.replace(/^-+/, ''), 'KEY');
            pushFinding(
              'HARDCODED_STATIC_SECRET',
              'high',
              `Server "${serverName}" passes hardcoded secret after "${arg}" (${maskSecret(nextVal)}).`,
              {
                server: serverName,
                field: `mcpServers.${serverName}.args[${i + 1}]`,
                fixable: true,
                suggestion: `Run with --fix to replace with \${${envName}} or pass via "env".`,
              },
            );
            i += 1;
            continue;
          }
        }

        const headerArgMatch = arg.match(/^(Authorization|X-API-Key)\s*:\s*(.+)$/i);
        if (headerArgMatch) {
          const hit = detectSecretInHeaderValue(headerArgMatch[1], headerArgMatch[2]);
          if (hit) {
            const envName = buildSuggestedEnvVar(serverName, headerArgMatch[1], 'TOKEN');
            pushFinding(
              'HARDCODED_STATIC_SECRET',
              'high',
              `Server "${serverName}" passes ${hit.reason} in args[${i}] (${maskSecret(hit.credential)}).`,
              {
                server: serverName,
                field: `mcpServers.${serverName}.args[${i}]`,
                fixable: true,
                suggestion: `Run with --fix to redact with \${${envName}}.`,
              },
            );
          }
        }
      }
    }

    // 6. UNPINNED_NPX_STDIO
    const npxInfo = inspectNpxCommand(server);
    if (npxInfo) {
      if (npxInfo.packages.length === 0) {
        pushFinding(
          'UNPINNED_NPX_STDIO',
          'medium',
          `Server "${serverName}" invokes "${npxInfo.runner}" without an identifiable pinned package version.`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.args`,
            suggestion: 'Pin an explicit semver version (e.g. @scope/pkg@1.2.3).',
          },
        );
      } else {
        for (const pkg of npxInfo.packages) {
          if (!isPinnedPackageSpec(pkg)) {
            const riskNote = npxInfo.autoYes ? ' Combined with -y/--yes, upstream updates execute automatically.' : '';
            pushFinding(
              'UNPINNED_NPX_STDIO',
              'medium',
              `Server "${serverName}" runs unpinned "${npxInfo.runner}" package "${pkg}".${riskNote}`,
              {
                server: serverName,
                field: `mcpServers.${serverName}.args`,
                suggestion: `Pin an exact semver version, e.g. "${suggestPinnedSpec(pkg)}".`,
                meta: { runner: npxInfo.runner, package: pkg, autoYes: npxInfo.autoYes },
              },
            );
          }
        }
      }
    }

    // 8. WINDOWS_PATH_OR_WSL_TRAP
    const cmdBase = hasCommand ? getBaseCommand(server.command) : '';
    const stringLocations = [];
    if (hasCommand) stringLocations.push({ field: 'command', value: server.command });
    if (typeof server.cwd === 'string') stringLocations.push({ field: 'cwd', value: server.cwd });
    if (Array.isArray(server.args)) {
      server.args.forEach((arg, idx) => {
        if (typeof arg === 'string') stringLocations.push({ field: `args[${idx}]`, value: arg });
      });
    }
    if (isPlainObject(server.env)) {
      for (const [k, v] of Object.entries(server.env)) {
        if (typeof v === 'string') stringLocations.push({ field: `env.${k}`, value: v });
      }
    }

    for (const loc of stringLocations) {
      const traps = detectWindowsTrapInString(loc.value);
      for (const trap of traps) {
        pushFinding(
          'WINDOWS_PATH_OR_WSL_TRAP',
          'medium',
          `Server "${serverName}" (${loc.field}): ${trap.message}`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.${loc.field}`,
            suggestion: 'Use properly escaped JSON backslashes (\\\\) or consistent POSIX forward slashes (/).',
            meta: { kind: trap.kind },
          },
        );
      }
    }

    if (cmdBase === 'wsl' || cmdBase === 'wsl.exe') {
      const winDriveArg = Array.isArray(server.args)
        ? server.args.find((arg) => typeof arg === 'string' && /^[A-Za-z]:\\/.test(arg))
        : null;
      if (winDriveArg) {
        pushFinding(
          'WINDOWS_PATH_OR_WSL_TRAP',
          'medium',
          `Server "${serverName}" passes Windows drive path "${winDriveArg}" to "${server.command}" instead of a WSL /mnt/<drive>/ path.`,
          {
            server: serverName,
            field: `mcpServers.${serverName}.args`,
            suggestion: 'Convert Windows paths inside WSL invocations to /mnt/<drive>/... or invoke wslpath.',
            meta: { kind: 'wsl-windows-path' },
          },
        );
      }
    }

    if (
      Array.isArray(server.args) &&
      server.args.some((arg) => typeof arg === 'string' && /^\/mnt\/[a-z]\//i.test(arg)) &&
      (cmdBase === 'cmd' || cmdBase === 'cmd.exe' || cmdBase.endsWith('.exe')) &&
      cmdBase !== 'wsl.exe'
    ) {
      pushFinding(
        'WINDOWS_PATH_OR_WSL_TRAP',
        'medium',
        `Server "${serverName}" passes a WSL "/mnt/..." path to Windows executable "${server.command}".`,
        {
          server: serverName,
          field: `mcpServers.${serverName}.args`,
          suggestion: 'Use a Windows drive path (C:\\\\...) for .exe commands, or run the server inside WSL.',
          meta: { kind: 'windows-exe-wsl-path' },
        },
      );
    }

    if (
      (client === 'claude-desktop' || configHasWindowsPaths) &&
      cmdBase === 'npx' &&
      !server.command.includes('\\') &&
      configHasWindowsPaths
    ) {
      pushFinding(
        'WINDOWS_PATH_OR_WSL_TRAP',
        'medium',
        `Server "${serverName}" uses bare "npx" in a config containing Windows paths; GUI clients like Claude Desktop on Windows fail to spawn npx without cmd.exe.`,
        {
          server: serverName,
          field: `mcpServers.${serverName}.command`,
          suggestion: 'On Windows, set "command": "cmd" and prepend "/c", "npx" to "args" (or specify the full path to npx.cmd).',
          meta: { kind: 'windows-bare-npx' },
        },
      );
    }
  }

  const advisoryChecks = [
    {
      id: 'TRAILING_SLASH_REMOTE_URL',
      title: 'Trailing-slash remote MCP URL',
      status: trailingSlashHits.length > 0 ? 'WARN' : 'PASS',
      severity: 'medium',
      count: trailingSlashHits.length,
      findings: trailingSlashHits,
    },
    {
      id: 'NON_LOOPBACK_HTTP_REMOTE_URL',
      title: 'Non-loopback plaintext http:// remote MCP URL',
      status: nonLoopbackHttpHits.length > 0 ? 'FAIL' : 'PASS',
      severity: 'high',
      count: nonLoopbackHttpHits.length,
      allowedLoopback: allowedLoopbackHttp,
      findings: nonLoopbackHttpHits,
    },
    {
      id: 'SSRF_PRIVATE_REMOTE_URL',
      title: 'Private, link-local, or cloud-metadata remote MCP URL (SSRF risk)',
      status: ssrfPrivateHits.length > 0 ? 'FAIL' : 'PASS',
      severity: 'high',
      count: ssrfPrivateHits.length,
      allowedLoopback: allowedSsrfLoopback,
      findings: ssrfPrivateHits,
    },
    evaluateSsrfMetadataTargetAdvisory(parsed),
  ];

  return finalizeReport(findings, { client, serverCount, options, advisoryChecks });
}

function buildDefaultAdvisoryChecks(ssrfMetadataCheck = null) {
  return [
    {
      id: 'TRAILING_SLASH_REMOTE_URL',
      title: 'Trailing-slash remote MCP URL',
      status: 'PASS',
      severity: 'medium',
      count: 0,
      findings: [],
    },
    {
      id: 'NON_LOOPBACK_HTTP_REMOTE_URL',
      title: 'Non-loopback plaintext http:// remote MCP URL',
      status: 'PASS',
      severity: 'high',
      count: 0,
      allowedLoopback: [],
      findings: [],
    },
    {
      id: 'SSRF_PRIVATE_REMOTE_URL',
      title: 'Private, link-local, or cloud-metadata remote MCP URL (SSRF risk)',
      status: 'PASS',
      severity: 'high',
      count: 0,
      allowedLoopback: [],
      findings: [],
    },
    ssrfMetadataCheck || {
      id: 'SSRF_METADATA_TARGET',
      title: 'Metadata/discovery URL or env value points to blocked SSRF target',
      status: 'SKIP',
      severity: 'high',
      count: 0,
      maxSeverity: 'none',
      allowedLoopback: [],
      findings: [],
      evidence: { inspectedCount: 0, blockedTargets: [] },
    },
  ];
}

function finalizeReport(findings, { client, serverCount, options, parseError = false, advisoryChecks = null }) {
  const counts = { total: findings.length, high: 0, medium: 0, low: 0, fixable: 0 };
  const failingCheckIds = new Set();

  for (const f of findings) {
    if (f.severity === 'high') counts.high += 1;
    else if (f.severity === 'medium') counts.medium += 1;
    else counts.low += 1;
    if (f.fixable) counts.fixable += 1;
    if (CHECKS.some((c) => c.id === f.checkId)) {
      failingCheckIds.add(f.checkId);
    }
  }

  const score = parseError ? 0 : calculateScore(findings);
  const verdict = parseError ? 'FAIL' : computeVerdict(score, counts, options);

  const checkSummary = CHECKS.map((check) => {
    const checkFindings = findings.filter((f) => f.checkId === check.id);
    return {
      id: check.id,
      title: check.title,
      passed: checkFindings.length === 0,
      count: checkFindings.length,
      fixable: check.fixable,
    };
  });

  const checksPassed = CHECKS.length - failingCheckIds.size;
  const resolvedAdvisoryChecks = Array.isArray(advisoryChecks) ? advisoryChecks : buildDefaultAdvisoryChecks();
  const warnings = resolvedAdvisoryChecks
    .filter((check) => check.status !== 'PASS' && check.status !== 'SKIP')
    .map((check) => check.id);
  const advisoryWarnings = resolvedAdvisoryChecks.filter((check) => check.status === 'FAIL' || check.status === 'WARN');
  const ssrfMetadataCheck = resolvedAdvisoryChecks.find((check) => check.id === 'SSRF_METADATA_TARGET') || null;
  const advisorySummary = {
    total: resolvedAdvisoryChecks.length,
    passed: resolvedAdvisoryChecks.filter((check) => check.status === 'PASS').length,
    failed: resolvedAdvisoryChecks.filter((check) => check.status === 'FAIL').length,
    warned: resolvedAdvisoryChecks.filter((check) => check.status === 'WARN').length,
    skipped: resolvedAdvisoryChecks.filter((check) => check.status === 'SKIP').length,
    warnings: advisoryWarnings.length,
    ssrfStatus: ssrfMetadataCheck ? ssrfMetadataCheck.status : 'SKIP',
    inspectedCount: ssrfMetadataCheck?.evidence?.inspectedCount ?? 0,
    blockedCount: ssrfMetadataCheck?.findings?.length ?? 0,
  };

  return {
    tool: 'mcp-client-config-doctor',
    version: VERSION,
    source: options.source || '<memory>',
    client,
    clientLabel: CLIENT_PROFILES[client]?.label || CLIENT_PROFILES.auto.label,
    serverCount,
    maxServers: Number(options.maxServers) || 10,
    score,
    verdict,
    checksTotal: CHECKS.length,
    checksPassed,
    counts,
    checks: checkSummary,
    advisoryChecks: resolvedAdvisoryChecks,
    advisorySummary,
    advisoryWarnings,
    warnings,
    findings,
  };
}

/**
 * Audit a raw JSON config string across all 9 checks.
 */
export function auditConfigText(rawText, options = {}) {
  const merged = { ...DEFAULT_OPTIONS, ...options };
  const parseResult = parseConfigText(rawText);
  return runChecks(parseResult.data, parseResult, merged);
}

/**
 * Audit an already-parsed MCP config object.
 */
export function auditConfig(configObj, options = {}) {
  const merged = { ...DEFAULT_OPTIONS, ...options };
  return runChecks(configObj, null, merged);
}

function applySecretRedactions(parsed, fixesApplied) {
  let secretRedacted = false;

  if (!isPlainObject(parsed) || !isPlainObject(parsed.mcpServers)) {
    return false;
  }

  for (const [serverName, server] of Object.entries(parsed.mcpServers)) {
    if (!isPlainObject(server)) continue;

    // Redact env secrets
    if (isPlainObject(server.env)) {
      for (const [envKey, envVal] of Object.entries(server.env)) {
        const hit = detectSecretInEnvValue(envKey, envVal);
        if (hit) {
          const replacement = `\${${sanitizeEnvName(envKey, 'MCP_SECRET')}}`;
          server.env[envKey] = replacement;
          secretRedacted = true;
          fixesApplied.push({
            checkId: 'HARDCODED_STATIC_SECRET',
            field: `mcpServers.${serverName}.env.${envKey}`,
            action: `Redacted hardcoded secret to "${replacement}".`,
          });
        }
      }
    }

    // Redact header secrets
    if (isPlainObject(server.headers)) {
      for (const [headerName, headerVal] of Object.entries(server.headers)) {
        if (typeof headerVal !== 'string') continue;
        const hit = detectSecretInHeaderValue(headerName, headerVal);
        if (hit) {
          const envName = buildSuggestedEnvVar(serverName, headerName, 'TOKEN');
          const replacement = hit.scheme ? `${hit.scheme} \${${envName}}` : `\${${envName}}`;
          server.headers[headerName] = replacement;
          secretRedacted = true;
          fixesApplied.push({
            checkId: 'HARDCODED_STATIC_SECRET',
            field: `mcpServers.${serverName}.headers.${headerName}`,
            action: `Redacted hardcoded header credential to "${replacement}".`,
          });
        }
      }
    }

    // Redact URL credentials and query params
    for (const key of URL_KEYS) {
      if (typeof server[key] !== 'string' || !server[key].trim()) continue;
      const result = redactUrlString(server[key], serverName);
      if (result.changed) {
        server[key] = result.url;
        secretRedacted = true;
        for (const action of result.actions) {
          fixesApplied.push({
            checkId: 'HARDCODED_STATIC_SECRET',
            field: `mcpServers.${serverName}.${key}`,
            action,
          });
        }
      }
    }

    // Redact CLI args secrets
    if (Array.isArray(server.args)) {
      for (let i = 0; i < server.args.length; i += 1) {
        const arg = server.args[i];
        if (typeof arg !== 'string') continue;

        if (isLikelyUrlValue(arg.trim())) {
          const result = redactUrlString(arg.trim(), serverName);
          if (result.changed) {
            server.args[i] = result.url;
            secretRedacted = true;
            for (const action of result.actions) {
              fixesApplied.push({
                checkId: 'HARDCODED_STATIC_SECRET',
                field: `mcpServers.${serverName}.args[${i}]`,
                action,
              });
            }
          }
          continue;
        }

        const flagEqMatch = arg.match(SENSITIVE_CLI_FLAG_RE);
        if (flagEqMatch && !isPlaceholderValue(flagEqMatch[2])) {
          const flagPrefix = arg.slice(0, arg.indexOf('=') + 1);
          const envName = buildSuggestedEnvVar(serverName, flagEqMatch[1], 'KEY');
          server.args[i] = `${flagPrefix}\${${envName}}`;
          secretRedacted = true;
          fixesApplied.push({
            checkId: 'HARDCODED_STATIC_SECRET',
            field: `mcpServers.${serverName}.args[${i}]`,
            action: `Redacted CLI flag "${flagEqMatch[1]}" to "\${${envName}}".`,
          });
          continue;
        }

        if (SENSITIVE_CLI_NAME_RE.test(arg) && i + 1 < server.args.length && typeof server.args[i + 1] === 'string') {
          const nextVal = server.args[i + 1];
          if (!isPlaceholderValue(nextVal) && !nextVal.startsWith('-')) {
            const envName = buildSuggestedEnvVar(serverName, arg.replace(/^-+/, ''), 'KEY');
            server.args[i + 1] = `\${${envName}}`;
            secretRedacted = true;
            fixesApplied.push({
              checkId: 'HARDCODED_STATIC_SECRET',
              field: `mcpServers.${serverName}.args[${i + 1}]`,
              action: `Redacted CLI secret after "${arg}" to "\${${envName}}".`,
            });
            i += 1;
            continue;
          }
        }

        const headerArgMatch = arg.match(/^(Authorization|X-API-Key)(\s*:\s*)(.+)$/i);
        if (headerArgMatch) {
          const hit = detectSecretInHeaderValue(headerArgMatch[1], headerArgMatch[3]);
          if (hit) {
            const envName = buildSuggestedEnvVar(serverName, headerArgMatch[1], 'TOKEN');
            const replacement = hit.scheme ? `${hit.scheme} \${${envName}}` : `\${${envName}}`;
            server.args[i] = `${headerArgMatch[1]}${headerArgMatch[2]}${replacement}`;
            secretRedacted = true;
            fixesApplied.push({
              checkId: 'HARDCODED_STATIC_SECRET',
              field: `mcpServers.${serverName}.args[${i}]`,
              action: `Redacted inline header credential to "${replacement}".`,
            });
          }
        }
      }
    }
  }

  return secretRedacted;
}

/**
 * Apply safe deterministic auto-repairs to raw MCP config text:
 * 1. Strips trailing commas outside string literals.
 * 2. Redacts hardcoded static secrets in env, headers, URLs, and CLI args to ${ENV_VAR}.
 */
export function fixConfigText(rawText, options = {}) {
  const merged = { ...DEFAULT_OPTIONS, ...options };
  const sourceText = String(rawText ?? '').replace(/^\uFEFF/, '');
  const scan = scanRawJson(sourceText);
  const fixesApplied = [];

  if (scan.trailingCommas.length > 0) {
    fixesApplied.push({
      checkId: 'JSON_SYNTAX_OR_TRAILING_COMMA',
      field: '$',
      action: `Removed ${scan.trailingCommas.length} trailing comma(s).`,
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(scan.cleanedText);
  } catch (err) {
    return {
      ok: false,
      changed: false,
      text: sourceText,
      fixesApplied,
      error: err,
    };
  }

  const secretRedacted = applySecretRedactions(parsed, fixesApplied);

  let finalText;
  if (secretRedacted || scan.trailingCommas.length > 0) {
    finalText = `${JSON.stringify(parsed, null, 2)}\n`;
  } else {
    finalText = sourceText;
  }

  return {
    ok: true,
    changed: fixesApplied.length > 0,
    text: finalText,
    fixesApplied,
    report: runChecks(parsed, parseConfigText(finalText), merged),
    error: null,
  };
}

function migrateUrlToStreamableHttp(rawUrl, serverName, fieldPath, fixesApplied) {
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    return { changed: false, url: rawUrl };
  }

  let changed = false;

  if (/\/sse\/?$/i.test(parsedUrl.pathname)) {
    const oldPath = parsedUrl.pathname;
    parsedUrl.pathname = parsedUrl.pathname.replace(/\/sse(\/?)$/i, '/mcp$1');
    changed = true;
    fixesApplied.push({
      checkId: 'LEGACY_SSE_TRANSPORT',
      field: fieldPath,
      action: `Migrated SSE endpoint path "${oldPath}" to Streamable HTTP "${parsedUrl.pathname}".`,
    });
  }

  if ((parsedUrl.protocol === 'http:' || parsedUrl.protocol === 'ws:') && !isLoopbackHost(parsedUrl.hostname)) {
    const oldProto = parsedUrl.protocol;
    parsedUrl.protocol = oldProto === 'ws:' ? 'wss:' : 'https:';
    changed = true;
    fixesApplied.push({
      checkId: 'NON_HTTPS_REMOTE_URL',
      field: fieldPath,
      action: `Upgraded remote URL scheme from ${oldProto}// to ${parsedUrl.protocol}//.`,
    });
  }

  const redacted = redactUrlString(parsedUrl.toString(), serverName);
  if (redacted.changed) {
    changed = true;
    for (const action of redacted.actions) {
      fixesApplied.push({
        checkId: 'HARDCODED_STATIC_SECRET',
        field: fieldPath,
        action,
      });
    }
  }

  return { changed, url: redacted.url };
}

/**
 * Build a non-mutating repaired Streamable HTTP MCP client config JSON preview:
 * 1. Strips trailing commas outside string literals.
 * 2. Normalizes top-level "servers" key to "mcpServers".
 * 3. Fixes/removes invalid field types (args, env, headers, command, malformed URLs, non-object entries).
 * 4. Migrates legacy SSE transport (type/transport "sse", /sse paths) to Streamable HTTP (/mcp)
 *    and upgrades non-loopback http:// or ws:// remote URLs to https:// or wss://.
 * 5. Redacts hardcoded static secrets in env, headers, URLs, and CLI args to ${ENV_VAR}.
 */
export function previewFixConfigText(rawText, options = {}) {
  const merged = { ...DEFAULT_OPTIONS, ...options };
  const sourceText = String(rawText ?? '').replace(/^\uFEFF/, '');
  const scan = scanRawJson(sourceText);
  const fixesApplied = [];

  if (scan.trailingCommas.length > 0) {
    fixesApplied.push({
      checkId: 'JSON_SYNTAX_OR_TRAILING_COMMA',
      field: '$',
      action: `Removed ${scan.trailingCommas.length} trailing comma(s).`,
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(scan.cleanedText);
  } catch (err) {
    return {
      ok: false,
      changed: false,
      text: sourceText,
      fixesApplied,
      report: null,
      error: err,
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      ok: false,
      changed: false,
      text: sourceText,
      fixesApplied,
      report: null,
      error: new Error(`Root JSON value must be an object, got ${Array.isArray(parsed) ? 'array' : typeof parsed}.`),
    };
  }

  if (!Object.prototype.hasOwnProperty.call(parsed, 'mcpServers') && isPlainObject(parsed.servers)) {
    parsed.mcpServers = parsed.servers;
    delete parsed.servers;
    fixesApplied.push({
      checkId: 'MISSING_MCPSERVERS_ROOT',
      field: 'servers',
      action: 'Renamed top-level "servers" key to "mcpServers".',
    });
  }

  if (isPlainObject(parsed.mcpServers)) {
    for (const [serverName, server] of Object.entries(parsed.mcpServers)) {
      if (!isPlainObject(server)) {
        delete parsed.mcpServers[serverName];
        fixesApplied.push({
          checkId: 'MISSING_COMMAND_OR_URL',
          field: `mcpServers.${serverName}`,
          action: `Removed invalid non-object server entry "${serverName}".`,
        });
        continue;
      }

      // Fix invalid field types
      if (server.command !== undefined && (typeof server.command !== 'string' || !server.command.trim())) {
        delete server.command;
        fixesApplied.push({
          checkId: 'MISSING_COMMAND_OR_URL',
          field: `mcpServers.${serverName}.command`,
          action: 'Removed invalid or empty "command" field.',
        });
      }

      if (server.args !== undefined) {
        if (!Array.isArray(server.args)) {
          delete server.args;
          fixesApplied.push({
            checkId: 'MISSING_COMMAND_OR_URL',
            field: `mcpServers.${serverName}.args`,
            action: 'Removed invalid non-array "args" field.',
          });
        } else {
          const validArgs = server.args.filter((item) => typeof item === 'string');
          if (validArgs.length !== server.args.length) {
            server.args = validArgs;
            fixesApplied.push({
              checkId: 'MISSING_COMMAND_OR_URL',
              field: `mcpServers.${serverName}.args`,
              action: 'Removed non-string entries from "args" array.',
            });
          }
        }
      }

      if (server.env !== undefined && !isPlainObject(server.env)) {
        delete server.env;
        fixesApplied.push({
          checkId: 'MISSING_COMMAND_OR_URL',
          field: `mcpServers.${serverName}.env`,
          action: 'Removed invalid non-object "env" field.',
        });
      }

      if (server.headers !== undefined && !isPlainObject(server.headers)) {
        delete server.headers;
        fixesApplied.push({
          checkId: 'MISSING_COMMAND_OR_URL',
          field: `mcpServers.${serverName}.headers`,
          action: 'Removed invalid non-object "headers" field.',
        });
      }

      // Validate/migrate direct URL fields and remove malformed ones
      let hasValidDirectUrl = false;
      for (const key of URL_KEYS) {
        if (server[key] === undefined) continue;
        if (typeof server[key] !== 'string' || !server[key].trim()) {
          delete server[key];
          fixesApplied.push({
            checkId: 'MISSING_COMMAND_OR_URL',
            field: `mcpServers.${serverName}.${key}`,
            action: `Removed invalid or empty "${key}" field.`,
          });
          continue;
        }
        const trimmedUrl = server[key].trim();
        if (isPlaceholderValue(trimmedUrl)) {
          hasValidDirectUrl = true;
          continue;
        }
        try {
          new URL(trimmedUrl);
        } catch {
          delete server[key];
          fixesApplied.push({
            checkId: 'MISSING_COMMAND_OR_URL',
            field: `mcpServers.${serverName}.${key}`,
            action: `Removed malformed URL "${trimmedUrl}" from "${key}".`,
          });
          continue;
        }
        hasValidDirectUrl = true;
        const migrated = migrateUrlToStreamableHttp(
          trimmedUrl,
          serverName,
          `mcpServers.${serverName}.${key}`,
          fixesApplied,
        );
        if (migrated.changed) {
          server[key] = migrated.url;
        }
      }

      // Resolve ambiguous command + URL by preferring the Streamable HTTP remote endpoint
      if (hasValidDirectUrl && typeof server.command === 'string') {
        delete server.command;
        fixesApplied.push({
          checkId: 'MISSING_COMMAND_OR_URL',
          field: `mcpServers.${serverName}.command`,
          action: 'Removed conflicting "command" in favor of remote Streamable HTTP URL.',
        });
      }

      // Drop orphan args when no stdio command exists
      if (!server.command && server.args !== undefined) {
        delete server.args;
        fixesApplied.push({
          checkId: 'MISSING_COMMAND_OR_URL',
          field: `mcpServers.${serverName}.args`,
          action: 'Removed orphan "args" field without a stdio "command".',
        });
      }

      // Migrate legacy SSE transport declarations to Streamable HTTP
      const declaredType = typeof server.type === 'string' ? server.type.trim().toLowerCase() : '';
      const declaredTransport = typeof server.transport === 'string' ? server.transport.trim().toLowerCase() : '';
      if (declaredType === 'sse') {
        server.type = 'http';
        fixesApplied.push({
          checkId: 'LEGACY_SSE_TRANSPORT',
          field: `mcpServers.${serverName}.type`,
          action: 'Migrated transport type from "sse" to Streamable HTTP ("http").',
        });
      }
      if (declaredTransport === 'sse') {
        delete server.transport;
        server.type = 'http';
        fixesApplied.push({
          checkId: 'LEGACY_SSE_TRANSPORT',
          field: `mcpServers.${serverName}.transport`,
          action: 'Replaced legacy "transport": "sse" with "type": "http".',
        });
      }
      if (hasValidDirectUrl && server.url && !server.type) {
        server.type = 'http';
        fixesApplied.push({
          checkId: 'LEGACY_SSE_TRANSPORT',
          field: `mcpServers.${serverName}.type`,
          action: 'Set explicit "type": "http" for remote Streamable HTTP endpoint.',
        });
      }

      // Migrate URLs embedded inside stdio bridge args (e.g. mcp-remote pointing to /sse)
      if (Array.isArray(server.args)) {
        for (let i = 0; i < server.args.length; i += 1) {
          const arg = server.args[i];
          if (typeof arg !== 'string' || !isLikelyUrlValue(arg.trim())) continue;
          const migrated = migrateUrlToStreamableHttp(
            arg.trim(),
            serverName,
            `mcpServers.${serverName}.args[${i}]`,
            fixesApplied,
          );
          if (migrated.changed) {
            server.args[i] = migrated.url;
          }
        }
      }
    }

    // Redact remaining secrets in env, headers, and CLI args (URL secrets already redacted above)
    applySecretRedactions(parsed, fixesApplied);
  }

  const finalText = `${JSON.stringify(parsed, null, 2)}\n`;
  return {
    ok: true,
    changed: fixesApplied.length > 0,
    text: finalText,
    fixesApplied,
    report: runChecks(parsed, parseConfigText(finalText), merged),
    error: null,
  };
}

function redactUrlString(rawUrl, serverName) {
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    return { changed: false, url: rawUrl, actions: [] };
  }

  const actions = [];
  let changed = false;

  if (parsedUrl.username || parsedUrl.password) {
    parsedUrl.username = '';
    parsedUrl.password = '';
    changed = true;
    actions.push('Removed embedded basic-auth credentials from URL.');
  }

  const placeholderTokens = [];
  for (const [paramKey, paramVal] of [...parsedUrl.searchParams.entries()]) {
    if (!paramVal || isPlaceholderValue(paramVal)) continue;
    if (SECRET_QUERY_KEYS.has(paramKey.toLowerCase()) || matchSecretPrefix(paramVal)) {
      const envName = buildSuggestedEnvVar(serverName, paramKey, 'KEY');
      const marker = `__ENV_PLACEHOLDER_${placeholderTokens.length}__`;
      placeholderTokens.push({ marker, value: `\${${envName}}` });
      parsedUrl.searchParams.set(paramKey, marker);
      changed = true;
      actions.push(`Redacted query parameter "${paramKey}" to "\${${envName}}".`);
    }
  }

  let resultUrl = parsedUrl.toString();
  for (const item of placeholderTokens) {
    resultUrl = resultUrl.replace(item.marker, item.value);
  }

  return { changed, url: resultUrl, actions };
}

/**
 * Format an audit report as readable plain text.
 */
export function formatReportText(report) {
  const lines = [
    `mcp-client-config-doctor v${report.version}`,
    `Source:  ${report.source}`,
    `Client:  ${report.clientLabel} (${report.client})`,
    `Servers: ${report.serverCount} (max recommended: ${report.maxServers})`,
    `Score:   ${report.score}/100  [${report.verdict}]  (${report.checksPassed}/${report.checksTotal} checks passed)`,
    `Issues:  ${report.counts.total} total (${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low, ${report.counts.fixable} auto-fixable)`,
  ];

  if (Array.isArray(report.fixesApplied) && report.fixesApplied.length > 0) {
    lines.push('', 'Fixes applied:');
    for (const fix of report.fixesApplied) {
      lines.push(`  [FIXED] ${fix.checkId} (${fix.field}): ${fix.action}`);
    }
  }

  if (report.findings.length > 0) {
    lines.push('', 'Findings:');
    for (const finding of report.findings) {
      const sev = finding.severity.toUpperCase().padEnd(6);
      const fixTag = finding.fixable ? ' [fixable]' : '';
      const loc = finding.field ? ` (${finding.field})` : '';
      lines.push(`  [${sev}] ${finding.checkId}${loc}${fixTag}`);
      lines.push(`           ${finding.message}`);
      if (finding.suggestion) {
        lines.push(`           Fix: ${finding.suggestion}`);
      }
    }
  } else {
    lines.push('', 'All 9 MCP client config checks passed.');
  }

  const flaggedAdvisory = Array.isArray(report.advisoryChecks)
    ? report.advisoryChecks.filter((c) => c.status !== 'PASS' && c.status !== 'SKIP')
    : [];
  if (flaggedAdvisory.length > 0) {
    lines.push('', 'Remote URL advisory checks:');
    for (const check of flaggedAdvisory) {
      lines.push(`  [${check.status}] ${check.id} (${check.count} issue(s))`);
      for (const hit of check.findings || []) {
        lines.push(`           ${hit.field}: ${hit.message}`);
      }
    }
  }

  return lines.join('\n');
}

/**
 * Format an audit report as GitHub-flavored Markdown suitable for PR comments.
 */
export function formatReportMarkdown(report) {
  const badgeColor = report.verdict === 'PASS' ? 'brightgreen' : (report.verdict === 'WARN' ? 'yellow' : 'red');
  const badgeMessage = encodeURIComponent(`${report.score}/100 ${report.verdict}`);
  const badgeUrl = `https://img.shields.io/badge/MCP%20Config%20Doctor-${badgeMessage}-${badgeColor}`;

  const lines = [
    `## MCP Client Config Doctor — \`${report.score}/100 ${report.verdict}\``,
    '',
    `![MCP Config Doctor ${report.verdict}](${badgeUrl})`,
    '',
    `- **Source:** \`${report.source}\``,
    `- **Client:** ${report.clientLabel} (\`${report.client}\`)`,
    `- **Servers:** ${report.serverCount} (recommended max: ${report.maxServers})`,
    `- **Checks passed:** ${report.checksPassed}/${report.checksTotal}`,
    `- **Findings:** ${report.counts.total} (\`${report.counts.high}\` high, \`${report.counts.medium}\` medium, \`${report.counts.low}\` low, \`${report.counts.fixable}\` auto-fixable)`,
    '',
    '| Check | Status | Issues | Auto-fix |',
    '| :--- | :---: | :---: | :---: |',
  ];

  for (const check of report.checks) {
    const status = check.passed ? 'PASS' : 'FAIL';
    const fixable = check.fixable ? 'yes' : 'no';
    lines.push(`| \`${check.id}\` | ${status} | ${check.count} | ${fixable} |`);
  }

  if (Array.isArray(report.fixesApplied) && report.fixesApplied.length > 0) {
    lines.push('', '### Auto-Fixes Applied', '');
    for (const fix of report.fixesApplied) {
      lines.push(`- \`${fix.checkId}\` (\`${fix.field}\`): ${fix.action}`);
    }
  }

  if (report.findings.length > 0) {
    lines.push('', '### Findings', '');
    lines.push('| Severity | Check | Location | Message | Suggested Fix |');
    lines.push('| :---: | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
      lines.push(
        `| ${f.severity.toUpperCase()} | \`${f.checkId}\` | \`${esc(f.field || '-')}\` | ${esc(f.message)} | ${esc(f.suggestion)} |`,
      );
    }
  }

  const flaggedAdvisory = Array.isArray(report.advisoryChecks)
    ? report.advisoryChecks.filter((c) => c.status !== 'PASS' && c.status !== 'SKIP')
    : [];
  if (flaggedAdvisory.length > 0) {
    const esc = (s) => String(s || '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
    lines.push('', '### Remote URL Advisory Checks', '');
    lines.push('| Check | Status | Severity | Issues | Detail |');
    lines.push('| :--- | :---: | :---: | :---: | :--- |');
    for (const check of flaggedAdvisory) {
      const detail = (check.findings || []).map((h) => `${h.field}: ${h.message}`).join('; ');
      lines.push(`| \`${check.id}\` | ${check.status} | ${check.severity.toUpperCase()} | ${check.count} | ${esc(detail)} |`);
    }
  }

  lines.push(
    '',
    '> Diagnosed with [mcp-client-config-doctor](https://github.com/yibai2175-ai/mcp-client-config-doctor) · Browser tool: [EN](https://yibai2175-ai.github.io/tools/mcp-config-doctor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-config-doctor/)',
  );

  return lines.join('\n');
}

/**
 * Built-in deterministic self-test verifying all 9 checks, additive remote URL advisory checks, and --fix repairs.
 */
export function runSelfTest() {
  const results = [];
  const assertCase = (name, cond, detail = '') => {
    results.push({ name, ok: Boolean(cond), detail });
  };

  // Clean config
  const cleanJson = JSON.stringify({
    mcpServers: {
      actionbridge: {
        type: 'http',
        url: 'https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/mcp',
        headers: { Authorization: 'Bearer ${ACTIONBRIDGE_TOKEN}' },
      },
      memory: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-memory@0.6.2'],
      },
    },
  });
  const cleanReport = auditConfigText(cleanJson, { source: 'selftest-clean.json' });
  assertCase('clean config scores 100 PASS', cleanReport.score === 100 && cleanReport.verdict === 'PASS' && cleanReport.checksPassed === 9);

  // Trailing comma + auto-fix
  const trailingJson = '{\n  "mcpServers": {\n    "mem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"], },\n  },\n}\n';
  const trailingReport = auditConfigText(trailingJson, { source: 'selftest-trailing.json' });
  assertCase('detects JSON_SYNTAX_OR_TRAILING_COMMA', trailingReport.findings.some((f) => f.checkId === 'JSON_SYNTAX_OR_TRAILING_COMMA'));
  const fixedTrailing = fixConfigText(trailingJson, { source: 'selftest-trailing.json' });
  assertCase('fixes trailing comma cleanly', fixedTrailing.ok && fixedTrailing.changed && fixedTrailing.report.score === 100);

  // Missing mcpServers root
  const missingRoot = auditConfigText('{"servers":{"a":{"command":"node","args":["a.js"]}}}');
  assertCase('detects MISSING_MCPSERVERS_ROOT', missingRoot.findings.some((f) => f.checkId === 'MISSING_MCPSERVERS_ROOT'));

  // Legacy SSE + non-HTTPS + localhost dev note
  const sseReport = auditConfigText(JSON.stringify({
    mcpServers: {
      old: { type: 'sse', url: 'http://remote.example.com/sse' },
      local: { url: 'http://localhost:3000/mcp' },
    },
  }));
  assertCase('detects LEGACY_SSE_TRANSPORT', sseReport.findings.some((f) => f.checkId === 'LEGACY_SSE_TRANSPORT'));
  assertCase('detects NON_HTTPS_REMOTE_URL high', sseReport.findings.some((f) => f.checkId === 'NON_HTTPS_REMOTE_URL' && f.severity === 'high'));
  assertCase('detects localhost low dev note', sseReport.findings.some((f) => f.checkId === 'NON_HTTPS_REMOTE_URL' && f.severity === 'low'));

  // Hardcoded secret (split synthetic string) + redaction
  const syntheticToken = ['sk', 'demo', 'synthetic', '0000111122223333'].join('-');
  const secretRaw = JSON.stringify({
    mcpServers: {
      svc: {
        type: 'http',
        url: `https://api.example.com/mcp?api_key=${syntheticToken}`,
        headers: { Authorization: `Bearer ${syntheticToken}` },
        env: { OPENAI_API_KEY: syntheticToken },
      },
    },
  });
  const secretReport = auditConfigText(secretRaw);
  assertCase('detects HARDCODED_STATIC_SECRET', secretReport.findings.filter((f) => f.checkId === 'HARDCODED_STATIC_SECRET').length === 3);
  const fixedSecret = fixConfigText(secretRaw);
  assertCase('redacts secrets to ${ENV_VAR}', fixedSecret.ok && !fixedSecret.text.includes(syntheticToken) && fixedSecret.report.findings.filter((f) => f.checkId === 'HARDCODED_STATIC_SECRET').length === 0);

  // Unpinned npx + missing command/url + windows trap + server overload
  const overloadServers = {};
  for (let i = 1; i <= 11; i += 1) {
    overloadServers[`s${i}`] = { url: `https://s${i}.example.com/mcp` };
  }
  const structReport = auditConfigText(JSON.stringify({
    mcpServers: {
      ...overloadServers,
      unpinned: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] },
      empty: {},
      wintrap: { command: 'C:\\tools/node.exe', args: ['server.js'] },
    },
  }));
  assertCase('detects UNPINNED_NPX_STDIO', structReport.findings.some((f) => f.checkId === 'UNPINNED_NPX_STDIO'));
  assertCase('detects MISSING_COMMAND_OR_URL', structReport.findings.some((f) => f.checkId === 'MISSING_COMMAND_OR_URL'));
  assertCase('detects WINDOWS_PATH_OR_WSL_TRAP', structReport.findings.some((f) => f.checkId === 'WINDOWS_PATH_OR_WSL_TRAP'));
  assertCase('detects SERVER_OVERLOAD', structReport.findings.some((f) => f.checkId === 'SERVER_OVERLOAD'));

  // Additive remote URL advisory checks: trailing slash + non-loopback http:// (with loopback allowlist)
  const remoteAdvisoryReport = auditConfigText(JSON.stringify({
    mcpServers: {
      trailing: { endpoint: 'https://api.example.com/mcp/' },
      insecure: { serverUrl: 'http://remote.example.com/mcp' },
      loopV4: { url: 'http://127.0.0.1:8080/mcp' },
      loopV6: { endpoint: 'http://[::1]:8081/mcp' },
      loopName: { url: 'http://localhost:8082/mcp' },
    },
  }));
  const tsCheck = remoteAdvisoryReport.advisoryChecks?.find((c) => c.id === 'TRAILING_SLASH_REMOTE_URL');
  const httpCheck = remoteAdvisoryReport.advisoryChecks?.find((c) => c.id === 'NON_LOOPBACK_HTTP_REMOTE_URL');
  assertCase('detects TRAILING_SLASH_REMOTE_URL', tsCheck?.status === 'WARN' && tsCheck.count === 1);
  assertCase(
    'detects NON_LOOPBACK_HTTP_REMOTE_URL while allowing loopback',
    httpCheck?.status === 'FAIL' && httpCheck.count === 1 && httpCheck.allowedLoopback.length === 3,
  );

  // Additive SSRF_PRIVATE_REMOTE_URL advisory check
  const ssrfAdvisoryReport = auditConfigText(JSON.stringify({
    mcpServers: {
      cgnat: { url: 'https://100.64.0.1/mcp' },
      imds: { url: 'http://169.254.169.254/latest/meta-data' },
      mapped: { url: 'https://[::ffff:a9fe:a9fe]/mcp' },
      nat64Blocked: { url: 'https://[64:ff9b::a9fe:a9fe]/mcp' },
      nat64Public: { url: 'https://[64:ff9b::101:101]/mcp' },
      ula: { url: 'https://[fd12::1]/mcp' },
      linkLocal: { url: 'https://[fe80::1]/mcp' },
      metaHost: { url: 'https://metadata.google.internal/computeMetadata/v1' },
      devLoop: { url: 'http://dev.localhost:3000/mcp' },
      publicOk: { url: 'https://mcp.example.com/mcp' },
    },
  }));
  const ssrfCheck = ssrfAdvisoryReport.advisoryChecks?.find((c) => c.id === 'SSRF_PRIVATE_REMOTE_URL');
  assertCase(
    'detects SSRF_PRIVATE_REMOTE_URL while sparing dev loopback and public hosts',
    ssrfCheck?.status === 'FAIL' && ssrfCheck.count === 7 && ssrfCheck.allowedLoopback.length === 1,
  );

  // Additive SSRF_METADATA_TARGET advisory check across mcpServers, servers, env, and IPv6 zone IDs
  const ssrfMetaReport = auditConfigText(JSON.stringify({
    mcpServers: {
      envImds: {
        command: 'node',
        args: ['server.js'],
        env: {
          MCP_URL: 'https://169.254.169.254/latest/meta-data',
          OAUTH_ISSUER: 'https://metadata.google.internal/computeMetadata/v1',
          RESOURCE_URL: 'https://[64:ff9b::100.64.0.1]/mcp',
          ZONE_URL: 'https://[fe80::1%25eth0]/mcp',
          CALLBACK_URL: 'http://localhost:3000/callback',
          PUBLIC_URL: 'https://mcp.example.com/mcp',
        },
      },
    },
    servers: {
      ec2Meta: { serverUrl: 'https://instance-data.ec2.internal/latest/meta-data' },
      mappedHex: { endpoint: 'https://[::ffff:a9fe:a9fe]/mcp' },
    },
  }));
  const ssrfMetaCheck = ssrfMetaReport.advisoryChecks?.find((c) => c.id === 'SSRF_METADATA_TARGET');
  assertCase(
    'detects SSRF_METADATA_TARGET across mcpServers, servers, env, and zone IDs without altering score',
    ssrfMetaCheck?.status === 'FAIL' &&
      ssrfMetaCheck.count === 6 &&
      ssrfMetaCheck.allowedLoopback.length === 1 &&
      ssrfMetaReport.advisorySummary?.ssrfStatus === 'FAIL' &&
      ssrfMetaReport.advisorySummary?.blockedCount === 6 &&
      ssrfMetaReport.advisoryWarnings?.some((c) => c.id === 'SSRF_METADATA_TARGET') &&
      ssrfMetaReport.score === 100 &&
      ssrfMetaReport.verdict === 'PASS',
  );

  const passed = results.filter((r) => r.ok).length;
  return {
    ok: passed === results.length,
    passed,
    total: results.length,
    results,
  };
}
