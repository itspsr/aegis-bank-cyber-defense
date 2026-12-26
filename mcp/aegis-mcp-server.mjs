#!/usr/bin/env node
/**
 * AEGIS MCP server — zero-dependency Model Context Protocol server (stdio).
 *
 * Lets AI agents (Claude Desktop, Cursor, VS Code, any MCP client) query
 * AEGIS's public, hourly-updated threat-intelligence data:
 *   https://itspsr.github.io/aegis-bank-cyber-defense/
 *
 * Run:  node mcp/aegis-mcp-server.mjs        (Node >= 18, no npm install)
 *
 * Safety / privacy:
 * - READ-ONLY. Public feed data only. No admin/user/payment/activity data,
 *   no writes, no scanning or probing of any system.
 * - Phishing domains/URLs are always returned DEFANGED (hxxp, [.]) and
 *   pasted URLs are never fetched.
 * - Ransomware victims are unverified leak-site claims, labelled as such.
 * - Tor exit listing means anonymity network, not malicious by itself.
 *
 * Data source: AEGIS_DATA_URL env override, else the live site's
 * data/live-attacks.json (10-minute cache), else the local repo copy at
 * ../data/live-attacks.json relative to this script.
 */
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import readline from 'node:readline';

const DEFAULT_DATA_URL =
  'https://itspsr.github.io/aegis-bank-cyber-defense/data/live-attacks.json';
const DATA_URL = process.env.AEGIS_DATA_URL || DEFAULT_DATA_URL;
const LOCAL_FALLBACK = join(
  dirname(fileURLToPath(import.meta.url)), '..', 'data', 'live-attacks.json');
const CACHE_MS = 10 * 60 * 1000;
const SUPPORTED_PROTOCOLS = ['2025-03-26', '2024-11-05'];
const SERVER_INFO = { name: 'aegis-threat-intel', version: '1.0.0' };

/* ---------------- data loading (cached, local fallback) ---------------- */
let cache = { at: 0, data: null, origin: null };

async function loadData() {
  if (cache.data && Date.now() - cache.at < CACHE_MS) return cache;
  let lastErr = null;
  try {
    const res = await fetch(DATA_URL, {
      headers: { 'user-agent': 'aegis-mcp-server/1.0 (+https://github.com/itspsr/aegis-bank-cyber-defense)' },
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${DATA_URL}`);
    const data = await res.json();
    cache = { at: Date.now(), data, origin: DATA_URL };
    return cache;
  } catch (err) {
    lastErr = err;
  }
  try {
    const data = JSON.parse(await readFile(LOCAL_FALLBACK, 'utf8'));
    cache = { at: Date.now(), data, origin: `local file ${LOCAL_FALLBACK}` };
    return cache;
  } catch {
    throw new Error(
      `Could not load AEGIS data: ${lastErr?.message || 'fetch failed'}; ` +
      `local fallback ${LOCAL_FALLBACK} also unavailable.`);
  }
}

/* ---------------- helpers ---------------- */
const defang = (s) =>
  String(s).replace(/^https?:\/\//i, (m) => m.replace(/^http/i, 'hxxp')).replace(/\./g, '[.]');

function isIPv4(s) {
  const p = s.split('.');
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255);
}
function isIPv6(s) {
  return /^[0-9a-fA-F:]+$/.test(s) && s.includes(':') && s.split(':').length >= 3;
}
function ipv4ToInt(s) {
  return s.split('.').reduce((a, x) => ((a << 8) + Number(x)) >>> 0, 0);
}
function ipv6ToBigInt(s) {
  let [head, tail] = s.split('::');
  const h = head ? head.split(':').filter(Boolean) : [];
  const t = tail !== undefined && tail ? tail.split(':').filter(Boolean) : [];
  if (tail === undefined && h.length !== 8) return null;
  const parts = [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t];
  if (parts.length !== 8 || parts.some((x) => !/^[0-9a-fA-F]{1,4}$/.test(x))) return null;
  return parts.reduce((a, x) => (a << 16n) + BigInt(parseInt(x, 16)), 0n);
}
function cidrContains(cidr, ip) {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr);
  if (isIPv4(base) && isIPv4(ip)) {
    if (bits === 0) return true;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return (ipv4ToInt(base) & mask) === (ipv4ToInt(ip) & mask);
  }
  if (isIPv6(base) && isIPv6(ip)) {
    const b = ipv6ToBigInt(base), i = ipv6ToBigInt(ip);
    if (b === null || i === null) return false;
    if (bits === 0) return true;
    const shift = BigInt(128 - bits);
    return (b >> shift) === (i >> shift);
  }
  return false;
}

const SOURCE_NAMES = {
  ransomware_live: 'ransomware.live claimed victims',
  feodo_tracker: 'abuse.ch Feodo Tracker botnet C2',
  cisa_kev: 'CISA Known Exploited Vulnerabilities',
  spamhaus_drop4: 'Spamhaus DROP (IPv4)',
  spamhaus_drop6: 'Spamhaus DROPv6 (IPv6)',
  blocklist_de: 'blocklist.de attacker IPs',
  cins_army: 'CINS Army bad-guys list',
  tor_exits: 'Tor exit nodes (anonymity, not inherently malicious)',
  ipsum: 'ipsum (IPs on 3+ lists)',
  phishing_db: 'Phishing.Database active links',
  epss: 'FIRST EPSS exploit probability',
  hibp_breaches: 'Have I Been Pwned breach catalogue',
  nvd_recent: 'NVD recent CVEs (7 days)',
  news_bleeping: 'BleepingComputer headlines',
  news_thn: 'The Hacker News headlines',
  et_compromised: 'Emerging Threats compromised IPs',
  firehol_level1: 'Firehol level1 blocklist',
  binarydefense: 'Binary Defense banlist',
  greensnow: 'GreenSnow blocklist',
};
const sourceName = (id) => SOURCE_NAMES[id] || id;

/** IP reputation: explainable weighted score, same spirit as the web app. */
function ipReputation(data, ip) {
  const intel = data.intel || {};
  const hits = [];
  const codes = (intel.ip_index || {})[ip] || '';
  for (const ch of codes) {
    const id = (intel.ip_codes || {})[ch];
    if (id) hits.push({ source: id, via: 'exact IP listing' });
  }
  for (const [cidr, ch] of intel.cidr_index || []) {
    if (cidrContains(cidr, ip)) {
      const id = (intel.cidr_codes || {})[ch];
      if (id) hits.push({ source: id, via: `inside ${cidr}` });
    }
  }
  const weights = {
    feodo_tracker: 35, spamhaus_drop4: 30, spamhaus_drop6: 30,
    firehol_level1: 15, blocklist_de: 12, cins_army: 10, ipsum: 12,
    et_compromised: 12, binarydefense: 10, greensnow: 10, tor_exits: 5,
  };
  let score = 0;
  const seen = new Set();
  for (const h of hits) {
    if (seen.has(h.source)) continue;
    seen.add(h.source);
    score += weights[h.source] ?? 10;
  }
  score = Math.min(100, score);
  const verdict =
    hits.length === 0 ? 'NOT LISTED'
    : score >= 60 ? 'HIGH RISK'
    : score >= 30 ? 'MEDIUM RISK'
    : 'LOW RISK';
  return {
    ip, verdict, reputation_score: score,
    listed_in: [...seen].map((id) => ({ source: id, name: sourceName(id) })),
    hits,
    note: hits.length === 0
      ? 'Not in the loaded indicator set. Absence is not a guarantee of safety (lookup set is capped).'
      : 'Score is a weighted sum across independent public lists; verify before blocking (shared hosting / recycled IPs can cause false positives). Tor listing alone means anonymity, not malice.',
  };
}

function phishingDomainSet(data) {
  return new Set((data.intel?.phishing?.domains || []).map((d) => d.toLowerCase()));
}

const INDIA_BRAND_KEYWORDS = [
  'sbi', 'hdfc', 'icici', 'axisbank', 'kotak', 'pnb', 'bankofbaroda', 'bob',
  'canarabank', 'unionbank', 'yesbank', 'idfc', 'indusind', 'paytm', 'phonepe',
  'gpay', 'googlepay', 'bhim', 'upi', 'kyc', 'npci', 'irctc', 'uidai', 'aadhaar',
];

function extractHost(input) {
  let s = input.trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/)[0];
  s = s.replace(/:\d+$/, '').replace(/^www\./, '');
  return s;
}

function phishingHeuristics(input, host) {
  const signals = [];
  const text = input.toLowerCase();
  for (const kw of INDIA_BRAND_KEYWORDS) {
    if (host.includes(kw)) signals.push(`host contains Indian bank/UPI brand keyword "${kw}"`);
  }
  for (const kw of ['verify', 'login', 'secure', 'update', 'refund', 'reward', 'free', 'gift', 'otp', 'password', 'account']) {
    if (host.includes(kw)) signals.push(`host contains urgency/credential keyword "${kw}"`);
  }
  if (isIPv4(host)) signals.push('host is a raw IP address, not a domain');
  if (host.includes('xn--')) signals.push('punycode host (possible homoglyph impersonation)');
  if ((host.match(/-/g) || []).length >= 3) signals.push('many hyphens in host');
  if (/\d{4,}/.test(host)) signals.push('long digit run in host');
  if (/\.(top|xyz|click|online|site|live|buzz|icu|rest|fit)$/.test(host)) {
    signals.push('TLD frequently abused for phishing');
  }
  if (/(bit\.ly|tinyurl|t\.co|rb\.gy|cutt\.ly|shorturl)/.test(text)) {
    signals.push('URL shortener hides the real destination');
  }
  return signals;
}

function cveRank(c) {
  // Same ranking spirit as the web app footer:
  // rank = EPSS% x10 + KEV(30) + ransomware(20) + CVSS x2
  let rank = 0;
  if (typeof c.epss === 'number') rank += c.epss * 1000;
  if (c.kev) rank += 30;
  if (c.ransomware_use && c.ransomware_use !== 'Unknown') rank += 20;
  if (typeof c.cvss === 'number') rank += c.cvss * 2;
  return Math.round(rank);
}

/* ---------------- tools ---------------- */
function requireString(args, field, max = 2048) {
  const v = args?.[field];
  if (typeof v !== 'string' || !v.trim()) throw new Error(`"${field}" is required (non-empty string).`);
  if (v.length > max) throw new Error(`"${field}" is too long (max ${max} characters).`);
  return v.trim();
}
function optLimit(args, def = 10, max = 100) {
  const n = args?.limit;
  if (n === undefined) return def;
  if (!Number.isInteger(n) || n < 1 || n > max) throw new Error(`"limit" must be an integer 1-${max}.`);
  return n;
}

const TOOLS = [
  {
    name: 'aegis_feed_status',
    description:
      'Status of the 19 public threat-intelligence feeds behind AEGIS: per-source ok/count/attribution, totals, and when the data was generated (refreshed hourly).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    async run(data, _args, meta) {
      return {
        generated_at: data.generated_at,
        data_origin: meta.origin,
        totals: data.totals,
        sources: (data.source_registry || []).map((s) => ({
          id: s.id, name: s.name, category: s.category, ok: s.ok,
          count: s.count, fetched_at: s.fetched_at, attribution: s.attribution, url: s.url,
        })),
      };
    },
  },
  {
    name: 'aegis_lookup_indicator',
    description:
      'Look up one indicator (IP, domain, URL, or CVE id) across all loaded AEGIS feeds and return a verdict with the sources that list it. URLs are defanged and never fetched.',
    inputSchema: {
      type: 'object',
      properties: { indicator: { type: 'string', description: 'IP address, domain, URL, or CVE id (e.g. CVE-2026-125615)' } },
      required: ['indicator'], additionalProperties: false,
    },
    async run(data, args) {
      const ind = requireString(args, 'indicator', 2048);
      if (/^cve-\d{4}-\d{4,}$/i.test(ind)) {
        const id = ind.toUpperCase();
        const hit = (data.intel?.cve_watch || []).find((c) => c.cve === id);
        return hit
          ? { indicator: id, type: 'cve', verdict: hit.kev ? 'KEV LISTED (known exploited)' : 'TRACKED', ...hit, patch_rank: cveRank(hit) }
          : { indicator: id, type: 'cve', verdict: 'NOT IN LOADED SET', note: 'Not in the loaded KEV/NVD recent window; that does not mean the CVE is safe or nonexistent.' };
      }
      if (isIPv4(ind) || isIPv6(ind)) {
        return { indicator: ind, type: 'ip', ...ipReputation(data, ind) };
      }
      const host = extractHost(ind);
      if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(host) && !isIPv4(host)) {
        throw new Error('Could not recognise indicator. Expected an IP, domain, URL, or CVE id.');
      }
      const set = phishingDomainSet(data);
      const listed = set.has(host);
      return {
        indicator: defang(ind), type: host === ind.toLowerCase() ? 'domain' : 'url', host: defang(host),
        verdict: listed ? 'PHISHING LISTED' : 'NOT LISTED',
        sources: listed ? [{ source: 'phishing_db', name: sourceName('phishing_db') }] : [],
        note: listed
          ? 'Exact host match in the Phishing.Database active list sample. Do not visit it.'
          : `Not in the loaded phishing domain sample (${set.size} of ${data.intel?.phishing?.total_domains ?? '?'} domains). Absence is not a guarantee of safety.`,
      };
    },
  },
  {
    name: 'aegis_ip_reputation',
    description:
      'Explainable IP reputation: which public blocklists (Spamhaus DROP, blocklist.de, CINS, ipsum, Feodo C2, Firehol, Tor exits, ...) list this IP, with a weighted 0-100 score.',
    inputSchema: {
      type: 'object',
      properties: { ip: { type: 'string', description: 'IPv4 or IPv6 address' } },
      required: ['ip'], additionalProperties: false,
    },
    async run(data, args) {
      const ip = requireString(args, 'ip', 64);
      if (!isIPv4(ip) && !isIPv6(ip)) throw new Error(`"${ip}" is not a valid IP address.`);
      return ipReputation(data, ip);
    },
  },
  {
    name: 'aegis_cve_patch_priority',
    description:
      'Patch-first CVE ranking merging CISA KEV (known exploited), FIRST EPSS exploitation probability, and NVD CVSS. Returns the top entries by patch rank.',
    inputSchema: {
      type: 'object',
      properties: { limit: { type: 'integer', description: 'How many CVEs to return (1-100, default 10)' } },
      additionalProperties: false,
    },
    async run(data, args) {
      const limit = optLimit(args, 10, 100);
      const rows = (data.intel?.cve_watch || [])
        .map((c) => ({ ...c, patch_rank: cveRank(c) }))
        .sort((a, b) => b.patch_rank - a.patch_rank)
        .slice(0, limit);
      return {
        ranking_formula: 'rank = EPSS% x10 + KEV(30) + known ransomware use(20) + CVSS x2',
        count: rows.length, cves: rows,
        attribution: 'CISA KEV; FIRST EPSS; NVD. EPSS is a probability of exploitation in the next 30 days.',
      };
    },
  },
  {
    name: 'aegis_india_threats',
    description:
      'India-focused threat snapshot: claimed ransomware victims in India, India-brand phishing domains in the loaded sample (defanged), and reporting contacts (CERT-In, 1930).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    async run(data) {
      const india = (data.by_country || []).find((c) => c.code === 'IN');
      const recentIndia = (data.recent_victims || []).filter((v) => v.country === 'IN');
      const domains = [...phishingDomainSet(data)];
      const brandDomains = domains.filter((d) =>
        INDIA_BRAND_KEYWORDS.some((kw) => d.includes(kw)));
      return {
        claimed_india_victims_7d: india?.victims ?? 0,
        recent_india_victims: recentIndia,
        victims_note: 'Ransomware victims are unverified leak-site claims, not confirmed breaches.',
        india_brand_phishing_domains_in_sample: brandDomains.length,
        phishing_sample_size: domains.length,
        phishing_total_domains: data.intel?.phishing?.total_domains ?? null,
        india_brand_phishing_examples_defanged: brandDomains.slice(0, 25).map(defang),
        report_in_india: {
          cert_in: 'incident@cert-in.org.in / 1800-11-4949 (6-hour reporting direction for in-scope organisations)',
          cyber_fraud: '1930 / cybercrime.gov.in',
        },
      };
    },
  },
  {
    name: 'aegis_breach_search',
    description:
      'Search recent data breaches in the Have I Been Pwned catalogue (company name or domain). Catalogue only — no email lookup. Credit: Have I Been Pwned, CC BY 4.0.',
    inputSchema: {
      type: 'object',
      properties: { query: { type: 'string', description: 'Company name or domain, e.g. "Stanley" or "adobe.com"' } },
      required: ['query'], additionalProperties: false,
    },
    async run(data, args) {
      const q = requireString(args, 'query', 200).toLowerCase();
      const recent = data.intel?.breaches?.recent || [];
      const matches = recent.filter((b) =>
        (b.name || '').toLowerCase().includes(q) || (b.domain || '').toLowerCase().includes(q));
      return {
        query: q, matches,
        loaded_set: `${recent.length} most recent of ${data.intel?.breaches?.total ?? '?'} catalogue breaches`,
        note: matches.length
          ? 'Data classes show what kind of personal data was exposed.'
          : 'No match in the loaded recent-breach set. Older breaches may not be loaded — that does not mean the company was never breached.',
        attribution: 'Breach data: Have I Been Pwned (haveibeenpwned.com), CC BY 4.0.',
      };
    },
  },
  {
    name: 'aegis_phishing_check',
    description:
      'Check a URL or domain for phishing: exact match against the Phishing.Database active list plus heuristic signals (brand impersonation, urgency keywords, raw IP host, punycode). The URL is defanged and never fetched.',
    inputSchema: {
      type: 'object',
      properties: { url_or_domain: { type: 'string', description: 'URL or domain to check (it will not be visited)' } },
      required: ['url_or_domain'], additionalProperties: false,
    },
    async run(data, args) {
      const input = requireString(args, 'url_or_domain', 2048);
      const host = extractHost(input);
      if (!host) throw new Error('Could not extract a host from the input.');
      const set = phishingDomainSet(data);
      const listed = set.has(host);
      const signals = phishingHeuristics(input, host);
      let score = listed ? 90 : 0;
      score = Math.min(100, score + signals.length * 12);
      const verdict =
        listed || score >= 60 ? 'HIGH RISK — likely phishing/scam'
        : score >= 30 ? 'SUSPICIOUS — verify before trusting'
        : 'NO STRONG SIGNALS — still verify sender/link context';
      return {
        input_defanged: defang(input), host_defanged: defang(host),
        verdict, risk_score: score,
        in_phishing_feed: listed,
        heuristic_signals: signals,
        advice: 'Never enter OTP/PIN/password from a link. Open your bank app or type the official address yourself. In India, report cyber fraud on 1930 / cybercrime.gov.in.',
        note: `Feed check covers a ${set.size}-domain sample of ${data.intel?.phishing?.total_domains ?? '?'} active phishing domains; not-listed does not mean safe.`,
      };
    },
  },
  {
    name: 'aegis_recent_victims',
    description:
      'Recent claimed ransomware victims from ransomware.live (unverified leak-site claims). Optionally filter by ISO country code, e.g. "IN" or "US".',
    inputSchema: {
      type: 'object',
      properties: {
        country: { type: 'string', description: 'Optional ISO 3166-1 alpha-2 country code' },
        limit: { type: 'integer', description: 'How many to return (1-100, default 10)' },
      },
      additionalProperties: false,
    },
    async run(data, args) {
      const limit = optLimit(args, 10, 100);
      let rows = data.recent_victims || [];
      if (args?.country !== undefined) {
        const cc = requireString(args, 'country', 2).toUpperCase();
        if (!/^[A-Z]{2}$/.test(cc)) throw new Error('"country" must be a 2-letter ISO code.');
        rows = rows.filter((v) => v.country === cc);
      }
      return {
        note: 'Unverified leak-site claims from ransomware.live — a listed organisation may not have been breached.',
        victims_24h: data.totals?.victims_24h, victims_7d: data.totals?.victims_7d,
        count: Math.min(limit, rows.length), victims: rows.slice(0, limit),
      };
    },
  },
  {
    name: 'aegis_security_news',
    description: 'Latest security headlines (BleepingComputer, The Hacker News) with dates and publisher links.',
    inputSchema: {
      type: 'object',
      properties: { limit: { type: 'integer', description: 'How many headlines (1-30, default 10)' } },
      additionalProperties: false,
    },
    async run(data, args) {
      const limit = optLimit(args, 10, 30);
      const items = (data.intel?.news || []).slice(0, limit);
      return { count: items.length, headlines: items };
    },
  },
  {
    name: 'aegis_blocklist_sources',
    description:
      'Public blocklist sources AEGIS can load into its firewall-rule builder, with indicator counts. Information only — this server never generates or applies rules to any third-party system.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    async run(data) {
      const ids = [
        'spamhaus_drop4', 'spamhaus_drop6', 'blocklist_de', 'cins_army', 'ipsum',
        'et_compromised', 'firehol_level1', 'binarydefense', 'greensnow',
        'feodo_tracker', 'tor_exits',
      ];
      const reg = Object.fromEntries((data.source_registry || []).map((s) => [s.id, s]));
      return {
        note: 'Use the AEGIS web app Blocklist module to load these and generate rules only for a server you own or are authorised to administer. Tor exits are anonymity infrastructure, not inherently malicious.',
        sources: ids.filter((id) => reg[id]).map((id) => ({
          id, name: sourceName(id), count: reg[id].count, ok: reg[id].ok,
          attribution: reg[id].attribution, url: reg[id].url,
        })),
      };
    },
  },
];

/* ---------------- MCP / JSON-RPC over stdio ---------------- */
function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}
function sendResult(id, result) { send({ jsonrpc: '2.0', id, result }); }
function sendError(id, code, message) { send({ jsonrpc: '2.0', id, error: { code, message } }); }

async function handle(msg) {
  const { id, method, params } = msg;
  const isNotification = id === undefined || id === null;
  try {
    switch (method) {
      case 'initialize': {
        const clientProto = params?.protocolVersion;
        sendResult(id, {
          protocolVersion: SUPPORTED_PROTOCOLS.includes(clientProto)
            ? clientProto : SUPPORTED_PROTOCOLS[0],
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
          instructions:
            'AEGIS threat-intelligence tools (read-only public data, hourly feeds). ' +
            'Phishing indicators are defanged; ransomware victims are unverified claims; ' +
            'not-listed never means guaranteed safe.',
        });
        break;
      }
      case 'notifications/initialized':
      case 'notifications/cancelled':
        break; // notifications: no response
      case 'ping':
        if (!isNotification) sendResult(id, {});
        break;
      case 'tools/list':
        sendResult(id, {
          tools: TOOLS.map(({ name, description, inputSchema }) =>
            ({ name, description, inputSchema })),
        });
        break;
      case 'tools/call': {
        const tool = TOOLS.find((t) => t.name === params?.name);
        if (!tool) {
          sendResult(id, {
            isError: true,
            content: [{ type: 'text', text: `Unknown tool: ${params?.name}` }],
          });
          break;
        }
        try {
          const { data, origin } = await loadData();
          const out = await tool.run(data, params.arguments || {}, { origin });
          sendResult(id, {
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
          });
        } catch (err) {
          sendResult(id, {
            isError: true,
            content: [{ type: 'text', text: `Error: ${err.message}` }],
          });
        }
        break;
      }
      default:
        if (!isNotification) sendError(id, -32601, `Method not found: ${method}`);
    }
  } catch (err) {
    if (!isNotification) sendError(id, -32603, `Internal error: ${err.message}`);
  }
}

const rl = readline.createInterface({ input: process.stdin, terminal: false });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    sendError(null, -32700, 'Parse error: expected newline-delimited JSON-RPC.');
    return;
  }
  // Handle sequentially per message; tool calls may await network/cache.
  handle(msg);
});
process.stderr.write(
  `aegis-mcp-server ready (stdio, ${TOOLS.length} tools, data: ${DATA_URL})\n`);
