# 🛡️ AEGIS – Bank Cyber Defense Command Center

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/Bharatboxcloud)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![Local tool](https://img.shields.io/badge/LOCAL%20DATA-STAYS%20IN%20YOUR%20BROWSER-cyan.svg)](#-important-limits--read-before-use)

**A real, working, local-only defensive security tool** — fraud detection, login guarding, phishing checks, log analysis, incident management and training in one cyber command center. Import your own transaction/login/log data and AEGIS analyses it **entirely inside your browser**: no backend, no uploads, no tracking.

> ⚠️ Seed data is simulated (**DEMO – SIMULATED DATA** badge). As soon as you import or add your own data, the badge switches to **LOCAL DATA – STAYS IN YOUR BROWSER** on every page. Never enter real banking credentials/OTP/PIN, and do not import real customer PII.

**▶️ Live app:** https://itspsr.github.io/aegis-bank-cyber-defense/

---

## ✨ What's real in v2

- **Persistent workspace** — customers, transactions, login events, incidents, rules, allow/block lists, phishing + log history, settings, academy progress and the audit log are saved in `localStorage` (versioned key `aegis-v2-state`) and survive reloads. Corrupt/old data falls back to the demo seed instead of crashing.
- **Real data import** (parsed locally, max 5 MB, bad rows skipped and counted, imported text always escaped before rendering):
  - **Transactions CSV/JSON** in Fraud Detector — scored by the fraud engine + your enabled rules, with factor-by-factor explanations.
  - **Login events CSV/JSON** in Login Guard — brute-force / credential-stuffing / impossible-travel / new-device detection re-runs over imported + existing events; brute-force accounts auto-lock; block-listed IPs/accounts can never succeed.
  - **Log files** (`.log` / `.txt` / `.csv`, paste, or samples) — findings and analysis history persist.
  - Downloadable sample CSV templates are built into both import panels.
- **Rules actually fire** — enabled Rule Builder rules evaluate every live, manual and imported transaction and can force **Allow / OTP / Hold / Block** (strongest rule wins; the fired rule is shown on the transaction). Back-testing on past data still works.
- **Thresholds change behaviour** — OTP/hold score lines, brute-force count + window, credential-stuffing account count and lock duration all drive the engines, not just the display.
- **Full CRUD** — customers (add/edit/delete, freeze/unfreeze), incidents (create, status/priority/assignee, notes, checklists, delete), allow/block lists (block list really blocks matching logins and transactions; allow list lowers risk), rules (create/edit/toggle/delete). Role permissions still enforced (Viewer is read-only).
- **Workspace backup/restore** — export the full state as JSON; import validates shape/version and asks for confirmation before replacing. Settings also has **Reset to demo data** and **Clear all my data** (with confirmation).
- **Persistent histories** — phishing checks, log analyses and the audit log (imports, CRUD, rule changes, backup/restore, resets, denied actions) survive reloads.

## 📥 Import formats

**Transactions** (Fraud Detector → Import) — header row required for CSV; JSON may be an array of row objects or `{ "transactions": [...] }`. Reasonable header aliases are accepted (`time`, `name`, `value`, `mode`, `city`, `payee`, …).

```csv
timestamp,customer,amount,channel,device,location,beneficiary
2026-12-26T10:15:00,Priya Nair,1250,UPI,Pixel 8 · Android,Mumbai,FreshMart Kirana
2026-12-26T02:40:00,Priya Nair,86000,UPI,Unknown Android,Delhi,Unknown Payee 777
```

Unknown customers are created automatically; new device/location/beneficiary and rapid-repeat payments are derived from the customer's profile and history.

**Login events** (Login Guard → Import) — JSON array or `{ "logins": [...] }` also works.

```csv
timestamp,account,ip,device,location,result
2026-12-26T10:15:00,priya.nair,203.0.113.21,Pixel 8 · Android,Mumbai,success
2026-12-26T10:16:00,priya.nair,198.51.100.77,Unknown Linux,Unknown,failure
```

`result` accepts `success`/`failure` (and common synonyms). An optional `password_hash` column enables same-password-across-accounts detection; without it, the same source IP failing across many accounts is flagged instead.

**Logs** (Log Analyzer) — upload `.log` / `.txt` / `.csv`, paste lines, or load a sample.

## ✨ Modules

| # | Module | What it does |
|---|--------|--------------|
| 1 | **Command Center** | KPI cards with sparklines, explained security score (0–100), threat level, rotating globe with animated attack arcs, live event feed, hourly risk + attack-type charts, top 5 risky accounts |
| 2 | **Fraud Detector** | Live stream + **CSV/JSON import**, factor-by-factor scoring, Allow / OTP check / Hold (thresholds configurable), approve / block / freeze, manual test, search, filters, CSV export |
| 3 | **Login Guard** | **CSV/JSON import**, brute-force / credential-stuffing / impossible-travel / new-device detection, auto-lock with countdown, allow/block lists that really enforce, session viewer |
| 4 | **Phishing & Scam Checker** | Text-only URL/SMS/email/UPI analysis: look-alike domains, IP/shortened links, urgency, OTP/PIN requests, fake KYC, lottery bait. Highlighted warning signs, verdict, advice, persistent history. **Pasted links are never opened** |
| 5 | **Log Analyzer** | Upload/paste/samples; SQL injection, XSS, path traversal, admin probing, command injection, floods, repeated failures — timeline, severity filter, suggested defence, persistent history |
| 6 | **Attack Simulator** | Training only: fraud wave, login attack, phishing campaign, traffic flood. Fake in-app events only — **zero network traffic** — with timed defence reactions |
| 7 | **Incident Center** | Create/edit/delete incidents; Open / Investigating / Resolved, priority, assignee, notes, timeline, response checklist per attack type |
| 8 | **Customer Profiles** | Add/edit/delete customers, masked account numbers, behaviour, devices, risk history, freeze/unfreeze |
| 9 | **Rule Builder** | `IF amount > 50000 AND new device THEN hold` — create/edit/toggle/delete, back-test, rules fire on live + manual + imported transactions |
| 10 | **Reports** | Daily/weekly summaries with charts, CSV + JSON export, printable view |
| 11 | **Academy** | Bank-fraud lessons + scored quiz, progress saved |
| 12 | **Settings & Roles** | Admin / Analyst / Viewer permissions, audit log, thresholds, themes, optional sound, **backup export/import**, reset/clear data |

## 🎨 Experience

- Deep navy-black HUD: animated hex grid, particles, scan lines, glassmorphism, glowing borders, angled corners, HUD brackets
- Neon cyan + magenta, green/amber/red risk colours; Orbitron / Rajdhani / JetBrains Mono
- Skippable boot screen, radar sweep, glitch on critical alerts, counting numbers, live ticker
- Collapsible sidebar, command palette (**Ctrl+K**), toast alerts, optional sound (off by default)
- Themes: **Cyber Blue**, **Matrix Green**, **Red Alert**; responsive, keyboard accessible, reduced-motion aware

## 🚀 Run it

No build step, no backend, no dependencies:

```bash
open index.html                 # just open the file, or
python3 -m http.server 8000     # then visit http://localhost:8000
```

Or use the [live app](https://itspsr.github.io/aegis-bank-cyber-defense/). Note: `localStorage` is per browser/origin, so data saved on the live site and data saved from a local file are separate workspaces — use Settings → Export/Import backup JSON to move between them.

## 🧠 How detection works

Detection engines are modular, commented and UI-free inside `index.html` (Fraud / Login / Phishing / Log / Rules), with one shared persisted state store:

- **Fraud scoring** — amount vs. customer average, new device, new location, odd hour, rapid repeats, new beneficiary, high-value line, allow/block lists, then your enabled rules. Every score is explained factor by factor.
- **Login guard** — sliding-window brute-force counting (configurable count/window), credential stuffing (same password hash or same source IP across accounts), impossible travel, new devices, block-list enforcement, auto-lock.
- **Phishing analysis** — text-only; links are inspected as characters and **never fetched, opened or resolved**.
- **Log analysis** — pattern detection with a suggested defence per finding.

## ⚠️ Important limits — read before use

- **Defensive and local only.** AEGIS is **not connected to any real bank** and cannot monitor real banking systems — that would require the bank's own permission and APIs. It analyses only data you import or type, plus its simulated seed stream.
- It **never scans, contacts, fetches or attacks real systems**, and never opens pasted links. The only network request is Google Fonts. The Attack Simulator creates fake in-app events only.
- Imported/added data stays **only in your browser's localStorage** — anyone with access to that browser profile can read it, and clearing site data deletes it (export a backup first). **Do not import real customer PII** or enter real credentials/OTP/PIN.
- Detection is transparent rule-based analysis, **not** a production fraud/ML model or a substitute for a bank's SOC. A "low risk" verdict is never a guarantee of safety.
- In a real fraud emergency in India: call your bank, dial **1930**, and report at cybercrime.gov.in.

## 🤝 Support

AEGIS is free and open source. If it helped you learn, teach or prototype bank cyber defence, consider supporting development:

- ♥ [GitHub Sponsors](https://github.com/sponsors/itspsr)
- ☕ [Ko-fi](https://ko-fi.com/bharatboxcloud)
- 🍵 [Buy Me a Coffee](https://buymeacoffee.com/Bharatboxcloud)

## 📄 License

[MIT](LICENSE) © Pratik Kumar ([@itspsr](https://github.com/itspsr))

---

**Keywords:** bank cyber security, fraud detection, phishing checker, login guard, brute force detection, log analyzer, SQL injection detection, XSS detection, incident response, security operations center, SOC dashboard, UPI fraud, scam checker, cyber defence training, local-first security tool
