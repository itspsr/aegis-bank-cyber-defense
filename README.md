# 🛡️ AEGIS – Bank Cyber Defense Command Center

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/Bharatboxcloud)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![Real data](https://img.shields.io/badge/REAL%20ANONYMISED%20DATA-ULB%202013-green.svg)](#-real-dataset-no-demo-seed)

**A defensive security command center running on real anonymised bank-fraud data** — fraud detection, login guarding, phishing checks, log analysis, incident management and training in one web app, with an **hourly-updated live cyber-attack globe**. No backend, no uploads, no tracking: your data never leaves your browser (the app fetches this site's own `data/live-attacks.json` and Google Fonts; two user-triggered tools below make privacy-preserving lookups — a 5-character password-hash prefix and public DNS TXT/MX queries).

**▶️ Live app:** https://itspsr.github.io/aegis-bank-cyber-defense/
**📊 Full-dataset report:** [REPORT.md](REPORT.md) · **🗂️ Sample data:** [data/ulb-creditcard-sample.csv](data/ulb-creditcard-sample.csv)

---

## 📊 Real dataset, no demo seed

Since v3, AEGIS has **no simulated seed data** — no fake customers, transactions, logins or incidents. On first run it loads the real **ULB / Worldline credit-card fraud dataset** (Machine Learning Group, Université Libre de Bruxelles; 284,807 anonymised European card transactions, September 2013, 492 labelled fraud = **0.173%**; licence **DbCL-1.0**; [Kaggle listing](https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud)). The badge on every page reads **REAL ANONYMISED DATA – ULB 2013**; once you import or add your own data it flips to **LOCAL DATA – STAYS IN YOUR BROWSER**.

- **Enriched sample, disclosed:** the app embeds **4,000 rows — all 492 fraud + 3,508 legitimate (fixed seed 42) = 12.3% fraud vs 0.173% in the full data**. That enrichment is stated wherever sample counts appear; the sample rate is never presented as the real rate. Same sample: [`data/ulb-creditcard-sample.csv`](data/ulb-creditcard-sample.csv) ([column mapping](data/README.md)).
- **Dataset replay, not a fake live stream:** Fraud Detector replays the real sample rows in elapsed-time order (play/pause/speed). Every row shows the engine verdict **next to its true dataset label** (Fraud/Legit), amounts in **€**, and Day + elapsed clock. Device/location/beneficiary are shown as **“Not in dataset”** — the ULB data is PCA-anonymised (V1–V28), so those factors are never invented.
- **Honest empty states:** Login Guard, Customer Profiles and Incident Center start empty because the dataset contains no logins, identities or incidents. Import/add your own data and they come alive. Settings offers **Restore ULB dataset** and **Clear all — empty workspace** (no demo seed comes back).
- **Full-data report built in:** the Reports page and [REPORT.md](REPORT.md) analyse **all 284,807 rows** (file SHA-256 verified: `76274b69…51a89`): amount bands, elapsed-hour fraud rates, anonymised-feature separation, and the explainable AEGIS scoring rule evaluated against true labels — **OTP ≥40: precision 4.94%, recall 71.95%; Hold ≥70: precision 67.57%, recall 15.24%**. Downloadable as Markdown/CSV/JSON, plus a printable view.
- **Realistic globe:** dotted-landmass Earth (hand-encoded continent outlines, orthographic projection, day/night terminator, atmosphere rim, specular highlight, graticule, stars, DPR-aware, reduced-motion aware, hover to pause). Europe — the dataset origin — is highlighted; ULB markers/arcs are labelled **schematic** because the dataset has no geo locations. No external images or textures.

## 🌍 Live cyber attacks — updated hourly

The Command Center globe has a **live layer** (toggle: Both / Live attacks / ULB dataset) fed by [`data/live-attacks.json`](data/live-attacks.json), refreshed **every hour** by the GitHub Actions workflow [`.github/workflows/update-attacks.yml`](.github/workflows/update-attacks.yml) (cron `17 * * * *` UTC + manual dispatch) running [`tools/update_attacks.py`](tools/update_attacks.py) (Python stdlib only, no API keys/secrets). It commits only when the data changed. The app fetches that same-origin JSON on load, every 60 minutes, and on **Refresh now**; offline/local-file use falls back to the last cached copy, then an embedded snapshot, always labelled with its generated date and a **STALE** badge when older than 3 hours or a refresh failed.

Sources (each optional — one failing keeps its last-good slice and never breaks the update):

| Source | What it adds |
|--------|--------------|
| [ransomware.live](https://www.ransomware.live/) | **Claimed** ransomware victims (24h / 7d totals, by victim country, recent list). ⚠️ These are **unverified claims from leak sites, not confirmed breaches**. Only victim/group/country/date/activity are stored — leak (onion) URLs, descriptions, screenshots and domains are never written to the repo. |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) | Online botnet command-and-control servers, aggregated by country and malware family for the globe, plus a capped `c2_indicators` list of the public IOC IPs (online first, max 200) that the Blocklist module can load as candidate block entries. Verify before blocking — shared hosting / recycled IPs cause false positives. |
| [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known Exploited Vulnerabilities added in the last 7/14 days (public domain, attributed to CISA). |
| [Spamhaus DROP + DROPv6](https://www.spamhaus.org/drop/) | Hijacked/criminal netblocks (The Spamhaus Project). Refetched at most every 6 hours per Spamhaus terms. |
| [blocklist.de](https://www.blocklist.de/en/index.html) · [CINS Army](https://cinsscore.com/) · [ipsum](https://github.com/stamparm/ipsum) (MIT) · [Emerging Threats compromised](https://rules.emergingthreats.net/) · [Binary Defense](https://www.binarydefense.com/) · [GreenSnow](https://greensnow.co/) · [Firehol level1](https://iplists.firehol.org/) | Attacker/compromised IP lists, aggregated into a capped lookup index (top 22,000 IPs, multi-source first; full counts in the registry). |
| [Tor exit nodes](https://check.torproject.org/torbulkexitlist) | Anonymity-network exits — **not inherently malicious**; flagged separately, never auto-blocked. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Active phishing links; domains sampled (10,000) for matching, URLs stored **defanged** only. |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit-probability scores (top 20 + scores for recent KEV CVEs). |
| [Have I Been Pwned](https://haveibeenpwned.com/) | Breach catalogue (CC BY 4.0, credited in-app): recent 100 by added date. No email search. |
| [NIST NVD](https://nvd.nist.gov/) | CVEs published in the last 7 days with CVSS where present. |
| [BleepingComputer](https://www.bleepingcomputer.com/) · [The Hacker News](https://thehackernews.com/) | Security headlines (RSS titles/links/dates only). CERT-In has no machine-readable RSS — the app links to cert-in.org.in advisories directly. |

**19 sources total**, all in one `data/live-attacks.json` (~1.4 MB, workflow unchanged). Dropped honestly: abuse.ch SSLBL (deprecated/empty), URLhaus/ThreatFox/MalwareBazaar (auth key required), OpenPhish community (no-redistribution terms), DShield (non-commercial licence). Lookup caps are disclosed in the UI; not-listed never means safe.

Globe markers sit at **country centroids** (approximate), sized by claimed victims (7d) + online C2; arcs toward India are **schematic direction only** — the feeds contain no attack paths. Country is the victim/C2 country as reported by each feed.

**Privacy:** by default the browser only fetches `data/live-attacks.json` from the same origin (plus Google Fonts). Imported/user data is never sent anywhere. The only exceptions are two tools you explicitly click: the Password Breach Checker sends just the first 5 hex characters of a locally computed SHA-1 (k-anonymity) to `api.pwnedpasswords.com`, and the Domain Security Checker sends public DNS TXT/MX queries for a domain you enter to `cloudflare-dns.com` (DNS-over-HTTPS). Both hosts are the only additions to the CSP `connect-src`. **To disable the hourly updates:** delete or disable `.github/workflows/update-attacks.yml` in the repo's Actions tab — the app keeps working from the last committed JSON / cache / snapshot. Note: GitHub pauses scheduled workflows in public repos after **60 days without repository activity**; any push re-enables them.

The Attack Simulator remains the **only** synthetic-event source, clearly labelled training-only, so the real dataset is never polluted with invented attacks. Academy lessons/quiz also remain.

## 🚀 Top-20 upgrade (India + SOC Tools + ML + PWA)

Fifteen modules in that upgrade (new: **SOC Tools**); login/admin later added a 16th (**Admin Panel**), all real/workable, no dead buttons:

1. **India Threat Panel** (Command + Threat Intel) — India claimed victims, phishing domains impersonating Indian bank/UPI brands (keyword match on the loaded sample, defanged, cap disclosed), CERT-In / 1930 / cybercrime.gov.in actions.
2. **Brand Watchlist** — fuzzy/typosquat matching of your brand against the phishing-domain sample, rechecked hourly, alerts on new look-alikes.
3. **UPI QR / UPI ID Checker** — local parse of `upi://pay` payloads: collect-request, pre-filled amount, refund/KYC keywords, payee-name mismatch. Never opens a payment app.
4. **Hindi/Hinglish mode** — nav, headings, key buttons/verdicts translated (dictionary-based; long copy falls back to English, disclosed in Settings).
5. **Incident Playbooks (India)** — ransomware, BEC, UPI fraud, digital arrest, phishing breach, insider; tick state saved; CERT-In 6-hour + 1930 steps.
6. **Bulk Lookup** — up to 500 mixed indicators pasted/uploaded, local verdict table, formula-safe CSV export, defanged URLs.
7. **Watchlist Alerts** — watch IPs/domains/CVEs; hourly refresh diffs listing status and alerts (toast + sidebar badge) on new listings.
8. **Threat Trends** — the hourly updater now records one history entry per day (90 kept) inside `data/live-attacks.json`; charts grow from real values only, no backfill.
9. **Asset–CVE Matcher** — paste/upload software inventory, matched by product name against KEV+EPSS+NVD watch (version-range limits disclosed).
10. **Sigma / YARA Generator** — indicator → escaped Sigma YAML + YARA rule, copy/download.
11. **Password Breach Checker** — HIBP Pwned Passwords k-anonymity: SHA-1 computed locally, only the 5-char prefix sent, input cleared, nothing stored/logged.
12. **Email Header Analyzer** — SPF/DKIM/DMARC, From vs Reply-To/Return-Path mismatches, free-mail brand impersonation, all local.
13. **Domain Security Checker** — MX/SPF/DMARC/DKIM via Cloudflare DNS-over-HTTPS for a domain you enter; grade + fixes. Public DNS only, no probing.
14. **Typosquat Generator** — omission/swap/doubling/homoglyph/keyword/TLD variants cross-checked against the phishing sample, defanged, exportable.
15. **File Hash Tool** — local SHA-256/SHA-1 of an uploaded file, EICAR signature + your own persisted hash blocklist. Honest limit: no public malware-hash feed loaded (MalwareBazaar needs an auth key).
16. **ML Fraud Model** — logistic regression trained offline on the ULB sample (log-amount, V14, micro-amount, odd-hour, capped amount; only V14 is retained in the sample). Held-out test (n=799, 98 fraud, seed-42 split): **AUC 0.975, @0.5 precision 75.4% / recall 90.8%**. In-app threshold slider with live confusion matrix vs the rule engine. Enriched sample + 2013 data — teaching model, not production defence.
17. **Transaction Anomaly Analytics** — amount distribution, velocity, odd-hour share, z-score outliers, hour chart over loaded transactions.
18. **SOC Daily Briefing** — one-click Markdown briefing (feeds, India, patch-first CVEs, incidents, alerts), copy/download/print.
19. **MITRE ATT&CK Mapping** — incidents + simulator scenarios mapped to 10 techniques with a coverage grid and drill-down.
20. **PWA + Offline** — `manifest.webmanifest` + `sw.js` + icons; installable, app shell cached, feed data network-first with cache fallback, offline/online toasts.

## 🔐 Login, roles & Admin Panel (local accounts)

A futuristic login screen now gates the app (animated radar/hex grid, glass card, caps-lock hint, show/hide password, error shake, lockout after 5 failed attempts with escalating 30s → 2min → 10min delays):

- **URLs:** normal users/demo → [`index.html`](https://itspsr.github.io/aegis-bank-cyber-defense/) · admin only → [`admin.html`](https://itspsr.github.io/aegis-bank-cyber-defense/admin.html) (redirects to `index.html#/admin`; bookmark it). The admin page shows **only** admin login (email pre-filled, first-run set-password, forgot-reset) — no demo card, no signup. Non-admin sessions hitting the admin URL get access-denied with logout/switch. Admin logout returns to the admin login; everyone else returns to the normal login.
- **Demo login (pre-filled on the normal page):** username `demo` / password `demo123` are already filled in — just click **Login** to check the demo, or replace them with your own ID/password. One-click **Login as Demo** also remains. Demo is **read-only demo data only**: DEMO MODE badge + watermark, ULB sample + threat-feed view, lookups/checkers allowed — but **no imports, exports/downloads, settings changes, blocklist rule copy/download, backup/restore, or Admin Panel**, enforced in the action handlers (not just hidden buttons). Demo actions never persist into the admin workspace (separate in-memory workspace, saves blocked), and the demo session auto-logs-out after **30 minutes**.
- **Admin:** identity `sirpratik8826@gmail.com`, **everything free/unlocked**, all 16 modules including the Admin Panel. There is **no preset admin password in this public code** — on first run **on the admin URL** the admin sets one (10+ characters); only a salted **PBKDF2-HMAC-SHA256 hash (210k iterations)** is stored in this browser. Forgot admin password = local reset clearing accounts/activity (no backdoor).
- **Self Sign Up (normal page, Sign Up tab):** username + password (min 8, confirm), email/display name optional → free local account, auto-logged-in. Duplicate username/email rejected; passwords stored only as salted PBKDF2 hashes. Signed-up users appear in the Admin Panel tagged **self signup** (admin-created ones tagged **admin-created**); the admin can upgrade them to Pro, disable or delete them. The form states honestly that the account lives in **this browser only** (no backend yet) — same device/browser login.
- **Local users (admin-managed):** the admin can create/disable/delete users, reset passwords, and set plan + expiry. **Free** = core modules, no exports. **Pro** = all tools except the Admin Panel. Normal login accepts `demo`, a signed-up/admin-created username, or the account email; the admin email only works on the admin URL. Sessions use a random token (only its SHA-256 hash is stored); *remember me* keeps the session across reloads until the timeout (admin-configurable 15min–8h, default 2h). The optional PIN lock still works as an extra lock after login.
- **Admin Panel (16th module, admin-only):** overview (local users, active users 24h/7d, logins today, plan split), user management, a **manual payments ledger** (user, ₹ amount, method, date, status, note; totals + CSV export — **no payment gateway is connected**), activity/browsing (per-user module views + tool actions, top-modules chart), website status (19-feed health, version, storage usage, audit-chain verify, sessions + force logout), and security (login-attempt log, lockouts, change admin password, session timeout).

> **Honest limit — local only:** AEGIS is a static GitHub Pages site with **no backend**, so accounts, sessions, activity and payments live **only in this browser's `localStorage`** (separate key, never in workspace backups). No fake users/payments/activity are seeded. Real multi-user accounts, online payments and cross-device tracking need a backend (e.g. Supabase/Firebase + a payment gateway) — that is the roadmap if AEGIS becomes a hosted product. Client-side gates stop casual access; anyone with the browser profile can bypass UI gates, so protect the device and use the PIN lock + encrypted backups.

## ✨ Modules

| # | Module | What it does |
|---|--------|--------------|
| 1 | **Command Center** | Sample/full-data KPIs with enrichment disclosure, explained security score, realistic globe with hourly live-attack layer (claimed victims + botnet C2 + CISA KEV, layer toggle, refresh, stale labelling) plus ULB Europe layer, event feed, full-data elapsed-hour fraud chart, verdict mix, top-5 riskiest transactions |
| 2 | **Fraud Detector** | ULB dataset replay (play/pause/speed) + your imported UPI/card/net-banking/ATM data; factor-by-factor scoring (dataset rule for ULB rows), Allow/OTP/Hold, engine-vs-label, approve/block (saved as local overrides), manual test, search/filters, CSV export |
| 3 | **Login Guard** | Starts empty (no logins in ULB data). Import login events → brute-force, credential-stuffing, impossible-travel, new-device detection, auto-lock countdowns, allow/block lists, sessions |
| 4 | **Phishing & Scam Checker** | Text-only URL/SMS/email/UPI analysis with highlighted warning signs + live Phishing.Database domain match — **pasted links are never opened** |
| 5 | **Log Analyzer** | Upload/paste/sample logs → SQLi, XSS, traversal, probing, flood, auth-failure findings with suggested defences |
| 6 | **Attack Simulator** | Training-only synthetic scenarios with timed defence reactions; zero network traffic |
| 7 | **Incident Center** | Starts empty; incidents from your actions/simulations/imports, with priority, assignee, notes, checklists |
| 8 | **Customer Profiles** | Starts empty (anonymised cohort has no identities); add/import customers, masked accounts, freeze/unfreeze |
| 9 | **Rule Builder** | IF → THEN rules that actually fire on dataset/manual/imported transactions; back-test before enabling |
| 10 | **Reports** | Full-284,807-row ULB report + workspace sample summary, charts, Markdown/CSV/JSON export, printable view |
| 11 | **Academy** | Bank-fraud lessons + scored quiz |
| 12 | **Blocklist / Firewall** | Attacker indicator intake (manual IP/CIDR/domain, paste-log auto-extract with preview, .txt/.csv import, one-click live Feodo C2 indicators), strict validation, private/reserved flagging, never-block allowlist + conflict detection, expiry/dedupe, block tester, and a rule generator (iptables, nftables, UFW, Nginx, Apache 2.4, Cloudflare WAF, AWS WAF JSON, Windows Firewall, fail2ban) with rollback in every export — for a server **you** own/administer, gated by an authorisation checkbox. India reporting panel (CERT-In / 1930 / cybercrime.gov.in) with a copyable incident-report draft; nothing is auto-sent |
| 13 | **Threat Intel** | Indicator lookup (IP/domain/URL/CVE/hash) across all 19 feeds with explainable IP-reputation score, CVE patch priority (KEV + EPSS + CVSS), breach watch (HIBP), advisories/news, source registry with live status + attribution, one-click feed loads into Blocklist, CSV/JSON/STIX-lite indicator export. All lookups are local; phishing URLs defanged, never fetched |
| 14 | **Settings & Roles** | Admin/Analyst/Viewer permissions, thresholds that drive engines, themes, sound, hash-chained audit log + verification, optional PIN lock, encrypted/plain backup & restore, Restore ULB / Clear-all |

## 💾 Persistence & your data

- Versioned `localStorage` store (`aegis-v3-state`). The ULB sample is re-derived from embedded rows on load — only your imported/added data, settings, histories, audit log and approve/block overrides on dataset rows are saved. Everything survives reloads; your data is never uploaded. The last fetched live-attack JSON is cached separately (`aegis-live-attacks`) for offline use.
- **v2 note:** v2 demo-era state/backups are intentionally **not migrated** — v3 starts from the real ULB dataset. Export a v2 backup before upgrading if you need old demo data.
- **Import formats** (parsed locally, max 5 MB, bad rows skipped/counted, imported text escaped):
  - Transactions CSV/JSON: `timestamp,customer,amount,channel,device,location,beneficiary` — plus optional `label,elapsed_seconds,v14` for ULB-format rows (scored by the dataset engine).
  - Login events CSV/JSON: `timestamp,account,ip,device,location,result`.
  - Logs: `.log` / `.txt` / `.csv` upload or paste.
- **Backup/restore:** full-workspace JSON export — **encrypted (AES-GCM-256, passphrase)** or plain (readable JSON, labelled with a warning). Import validates app/version/shape, detects encrypted backups and asks for the passphrase, and confirms before replacing.

## 🔐 Security

AEGIS is defensive and local-only; see [SECURITY.md](SECURITY.md) for reporting (GitHub Security Advisories / issues; [`.well-known/security.txt`](.well-known/security.txt)).

- **Content-Security-Policy:** `default-src 'self'`, `connect-src 'self'` (the page can fetch only its own origin — `data/live-attacks.json`), `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `referrer: no-referrer`. Honest limit: `script-src`/`style-src` still need `'unsafe-inline'` because this is a single-file app with inline JS/CSS and no build step; Google Fonts is the only third-party origin allowed (fonts/styles).
- **Import/export safety:** prototype-pollution guard (`__proto__`/`constructor`/`prototype` stripped at any depth) on all JSON imports/restores, 5 MB import caps, XSS escaping of feed/imported strings, control-character stripping, and CSV formula-injection escaping (`= + - @` cells prefixed) on every CSV export.
- **Workspace PIN lock (optional, off by default):** 4–8 digit PIN stored only as a salted PBKDF2-HMAC-SHA256 hash (WebCrypto); locks on load, on demand, and after 10 minutes idle; wrong PINs are delayed. **Plainly: the PIN is a local lock, not encryption of `localStorage`** — anyone with your browser profile can read the stored workspace. Forgot PIN = clear workspace data (no backdoor).
- **Tamper-evident audit log:** every entry is SHA-256 hash-chained to the previous one; Settings → **Verify audit chain** detects edited/deleted/reordered entries (legacy entries are migrated with a genesis marker).
- **Encrypted backup:** AES-GCM-256 + PBKDF2-HMAC-SHA256 (210,000 iterations) passphrase encryption for exported workspaces — this is the real protection for exported data. The passphrase is never stored; lose it and the backup is unrecoverable. Plain backup remains available with a warning label.
- **Firewall rule safety:** rules are generated only from strictly validated IP/CIDR/domain indicators; private/reserved/loopback and very broad ranges are flagged and excluded unless you explicitly override per entry; allowlisted (never-block) indicators are always excluded and shown as conflicts; free-text is control-stripped so it cannot inject shell/PowerShell/nginx lines; copy/download requires ticking *“I own or am authorised to administer the target server”*. AEGIS never connects to or changes any server — including any bank's.

## 💻 Run on Windows / macOS / Linux

AEGIS is a static web app (HTML/CSS/JS, no build step, no backend), so **every tool runs the same on Windows, macOS and Linux** — and on phones. Four ways, easiest first:

### 1. Live website — zero install (recommended)

Open **https://itspsr.github.io/aegis-bank-cyber-defense/** in any modern browser (Chrome, Edge, Firefox, Safari). All 16 modules work, and the threat feeds refresh hourly on the hosted site. Admin login: https://itspsr.github.io/aegis-bank-cyber-defense/admin.html

### 2. Install as an app (PWA) — own window, offline shell

- **Windows / macOS / Linux (Chrome or Edge):** open the live site → click the **Install** icon in the address bar (or browser menu → *Install app / Save and share → Install page as app*). AEGIS gets its own window and desktop/Start-menu icon.
- **macOS (Safari):** open the live site → **File → Add to Dock**.
- **iPhone / Android:** open the live site → Share/menu → **Add to Home Screen**.

The installed app keeps the app shell + last feed data available offline (service worker); fresh feed data needs internet.

### 3. Download and run locally (ZIP + one script)

1. On GitHub: **Code → Download ZIP**, then unzip anywhere.
2. Run the script for your system (needs free **Python 3** — [python.org](https://www.python.org/downloads/) or Microsoft Store; it only serves the files locally):
   - **Windows:** double-click **`run-windows.bat`**
   - **macOS / Linux:** double-click **`run-mac-linux.sh`**, or in a terminal: `./run-mac-linux.sh`
3. Your browser opens **http://localhost:8080** (admin: http://localhost:8080/admin.html). Keep the script window open; press `Ctrl+C` to stop.

Local-copy notes: the ZIP includes a snapshot of the threat-feed data (`data/live-attacks.json`). The **hourly auto-update happens only on the hosted site** — a local copy's feed data refreshes when you re-download the ZIP, or by running `python3 tools/update_attacks.py` yourself. Accounts, imports and settings are stored per browser (localStorage), so a local copy and the live site have separate logins/data.

### 4. Docker (optional)

With [Docker](https://www.docker.com/products/docker-desktop/) installed, from the unzipped/cloned folder:

```bash
docker compose up --build
# then http://localhost:8080  (admin: /admin.html)
```

Stop with `Ctrl+C`, then `docker compose down`. (Tiny `Dockerfile` + `docker-compose.yml`, nginx:alpine serving the static files on port 8080.)

### Honest notes

- **Don't just double-click `index.html`:** opening via `file://` partially works, but the service worker/PWA install and the live-feed fetch need `http://localhost` or `https` — use method 1, 3 or 4 for the full app.
- **Internet needed for:** fresh threat feeds, Google Fonts, the Password Breach Checker (hash-prefix lookup) and the Domain Security Checker (DNS lookup). Everything else — fraud detector, phishing/UPI/header checkers, log analyzer, blocklist, ML model, reports — runs fully locally in your browser.
- **No native `.exe` / `.dmg` / AppImage yet.** The PWA install (method 2) is the app-like option today; Tauri/Electron packaging is a possible future phase, not a current download.

## 🤖 For AI agents (MCP)

AI agents can query AEGIS threat intel directly via a **zero-dependency MCP
server** (Node ≥ 18, no `npm install`):

```bash
node mcp/aegis-mcp-server.mjs
```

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

10 read-only tools: feed status, indicator lookup, IP reputation, CVE patch
priority, India threats, breach search, phishing check, recent claimed
victims, security news, blocklist sources. Public data only — no
admin/user/payment data, phishing indicators defanged, pasted URLs never
fetched. Full guide: [mcp/README.md](mcp/README.md). Agents can also read
[llms.txt](llms.txt) and [openapi.json](openapi.json) on the live site.

## ⚠️ Important limits — read before use

- **2013, Europe, two days, PCA-anonymised.** Do not generalise fraud rates or patterns to today's payments (especially not UPI/India). V1–V28 meanings are undisclosed; there is no customer/device/location/merchant information.
- **Elapsed time only** — exact clock times are unpublished; “hour” means elapsed-time hour.
- **Enriched sample** — 12.3% fraud in-app vs 0.173% full data. Always use [REPORT.md](REPORT.md) full-data numbers when quoting.
- **Teaching baseline, not a production model.** The explainable rule's full-data precision/recall are published above and in REPORT.md.
- **Live layer is claims + counts, not confirmed attacks.** Ransomware victims are unverified leak-site claims; a listed organisation may not have been breached. Feodo C2 counts cover only the botnet families that tracker follows. Do not use the live layer for decisions about real organisations.
- **Not connected to any real bank.** AEGIS never scans, contacts or attacks real systems, never opens pasted links, and must not be used for decisions about real people or payments. The Blocklist module cannot block attackers on any bank's server — only that bank's own SOC can change its infrastructure; AEGIS generates rules for a server **you** own/administer, which you review and apply yourself (verify indicators first: shared hosting/CGNAT/recycled IPs can lock out innocent users).
- **Never enter real banking credentials/OTP/PIN**, and do not import real customer PII. In a real fraud emergency in India: call your bank, dial **1930**, report at cybercrime.gov.in.

## 🤝 Support

AEGIS is free and open source. If it helped you learn or teach bank cyber defence:

- ♥ [GitHub Sponsors](https://github.com/sponsors/itspsr)
- ☕ [Ko-fi](https://ko-fi.com/bharatboxcloud)
- 🍵 [Buy Me a Coffee](https://buymeacoffee.com/Bharatboxcloud)

## 📄 License & attribution

Code: [MIT](LICENSE) © Pratik Kumar ([@itspsr](https://github.com/itspsr)).
Dataset: Machine Learning Group – ULB / Worldline credit-card fraud dataset, **DbCL-1.0** — see [data/README.md](data/README.md).

---

**Keywords:** bank cyber security, fraud detection, ULB credit card fraud dataset, phishing checker, login guard, log analyzer, incident response, SOC dashboard, UPI fraud, scam checker, cyber defence training
