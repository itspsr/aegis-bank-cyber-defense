# 🤖 AEGIS MCP Server — threat intel for AI agents

A **zero-dependency** [Model Context Protocol](https://modelcontextprotocol.io)
server that lets AI agents (Claude Desktop, Cursor, VS Code, any MCP client)
query AEGIS's public threat-intelligence data — the same 19 hourly feeds that
power https://itspsr.github.io/aegis-bank-cyber-defense/

- **No `npm install`.** One file, Node ≥ 18, stdio transport.
- **Read-only, public data only.** No admin/user/payment/activity data, no
  writes, no scanning or probing of any system.
- Phishing indicators are returned **defanged** (`hxxp`, `[.]`); pasted URLs
  are never fetched. Ransomware victims are labelled **unverified claims**.

## Run

```bash
git clone https://github.com/itspsr/aegis-bank-cyber-defense
cd aegis-bank-cyber-defense
node mcp/aegis-mcp-server.mjs
```

Data comes from the live site's `data/live-attacks.json` (10-minute cache),
falling back to the local repo copy if the network is unavailable.
Override with `AEGIS_DATA_URL=https://…/live-attacks.json`.

## Connect your agent

Replace `/path/to/aegis-bank-cyber-defense` with your clone path.

**Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "aegis": {
      "command": "node",
      "args": ["/path/to/aegis-bank-cyber-defense/mcp/aegis-mcp-server.mjs"]
    }
  }
}
```

**Cursor** (`.cursor/mcp.json`) and **VS Code** (`.vscode/mcp.json`):

```json
{
  "servers": {
    "aegis": {
      "type": "stdio",
      "command": "node",
      "args": ["/path/to/aegis-bank-cyber-defense/mcp/aegis-mcp-server.mjs"]
    }
  }
}
```

**Generic MCP client:** stdio transport, command `node`, args
`["/path/to/aegis-bank-cyber-defense/mcp/aegis-mcp-server.mjs"]`.
Protocol versions `2025-03-26` and `2024-11-05` are supported.

## Tools

| Tool | What it does | Example |
|---|---|---|
| `aegis_feed_status` | 19 feeds: status, counts, attribution, generated time | — |
| `aegis_lookup_indicator` | IP/domain/URL/CVE verdict across all feeds | `{"indicator":"193.47.62.149"}` |
| `aegis_ip_reputation` | Weighted 0–100 score + which lists flag the IP | `{"ip":"8.8.8.8"}` |
| `aegis_cve_patch_priority` | KEV + EPSS + CVSS patch-first ranking | `{"limit":5}` |
| `aegis_india_threats` | India victims, India-brand phishing (defanged), CERT-In/1930 | — |
| `aegis_breach_search` | Recent breaches by company/domain (HIBP, CC BY 4.0) | `{"query":"Stanley"}` |
| `aegis_phishing_check` | Feed match + heuristic signals; URL never fetched | `{"url_or_domain":"sbi-kyc-verify.example.com"}` |
| `aegis_recent_victims` | Claimed ransomware victims, optional country filter | `{"country":"IN"}` |
| `aegis_security_news` | Latest security headlines | `{"limit":5}` |
| `aegis_blocklist_sources` | Blocklist sources + counts (info only) | — |

Try asking your agent: *"Use aegis to check if 193.47.62.149 is dangerous"*,
*"What should I patch first this week?"*, or
*"Any India-brand phishing domains right now?"*

## Privacy & safety notes

- The server only fetches one public JSON file from the AEGIS site (or reads
  the local copy). Tool arguments (IPs, domains, CVE ids you ask about) are
  matched **locally** in memory — they are not sent anywhere.
- Lookup/phishing sets are capped samples: **not-listed ≠ safe**.
- Tor exit listing means anonymity infrastructure, not malice by itself.
- Verify indicators before blocking anything; shared hosting/CGNAT/recycled
  IPs can lock out innocent users. Firewall rules belong only on servers you
  own or are authorised to administer (use the web app's Blocklist module).
- Feed attributions: ransomware.live, abuse.ch Feodo, CISA KEV, Spamhaus
  DROP (credit The Spamhaus Project), blocklist.de, CINS Army, ipsum,
  Phishing.Database, FIRST EPSS, Have I Been Pwned (CC BY 4.0), NVD,
  BleepingComputer, The Hacker News, Emerging Threats, Firehol,
  Binary Defense, GreenSnow, Tor Project.

## Agent discovery files on the website

- `llms.txt` — agent-readable summary + MCP instructions
- `openapi.json` — OpenAPI 3.1 description of the public data endpoint
- `robots.txt` / `sitemap.xml` — crawler guidance
