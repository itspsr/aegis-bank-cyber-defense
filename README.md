# 🛡️ AEGIS – Bank Cyber Defense Command Center

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/Bharatboxcloud)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![Demo](https://img.shields.io/badge/DEMO-SIMULATED%20DATA-magenta.svg)](#-important-demo--simulated-data)

**A defensive security prototype for a fictional bank.** AEGIS shows how a bank security team could monitor fraud, guard logins, check phishing messages, analyse logs, train with safe simulations, and manage incidents — all in one cyber command center.

> ⚠️ **DEMO – SIMULATED DATA.** Every customer, account, transaction, alert and attack in this app is fictional and generated inside the browser. Never enter real banking details.

**▶️ Live demo:** https://itspsr.github.io/aegis-bank-cyber-defense/

---

## ✨ Modules

| # | Module | What it does |
|---|--------|--------------|
| 1 | **Command Center** | KPI cards with sparklines, explained security score (0–100), threat level, rotating globe with animated attack arcs, live event feed, hourly risk + attack-type charts, top 5 risky accounts |
| 2 | **Fraud Detector** | Live UPI / card / net-banking / ATM stream (pause, resume, speed), factor-by-factor risk scoring, 0–39 Allow · 40–69 OTP check · 70–100 Hold, approve / block / freeze, manual test form, search, filters, CSV export |
| 3 | **Login Guard** | Brute-force (5 failures in 1 minute), credential-stuffing, impossible-travel and new-device detection, temporary lock with countdown, allow/block lists, session viewer with end-session |
| 4 | **Phishing & Scam Checker** | Checks URLs, SMS, email and UPI messages for look-alike domains, IP/shortened links, urgency, OTP/PIN requests, fake KYC and lottery wording — highlighted warning signs, verdict, advice, history. **Pasted links are never opened** |
| 5 | **Log Analyzer** | Upload `.log` / `.txt` / `.csv` or use samples; detects SQL injection, XSS, path traversal, request floods and repeated failures, with timeline, severity filter and a suggested defence per finding |
| 6 | **Attack Simulator** | Training only: fraud wave, login attack, phishing campaign, traffic flood. Creates fake events **inside the app only — zero network traffic** — and shows how each defence reacted and how fast |
| 7 | **Incident Center** | All alerts in one place: Open / Investigating / Resolved, priority, assignee, notes, timeline, step-by-step response checklist per attack type |
| 8 | **Customer Profiles** | Fictional customers with masked account numbers, normal behaviour, devices, risk history, freeze / unfreeze |
| 9 | **Rule Builder** | Create, edit and toggle rules like `IF amount > 50000 AND new device THEN hold`; back-test a rule on past data before enabling it |
| 10 | **Reports** | Daily and weekly summaries with charts, CSV + JSON export, printable view |
| 11 | **Academy** | Short lessons on bank fraud and a scored quiz |
| 12 | **Settings & Roles** | Demo roles (Admin / Analyst / Viewer) with different permissions, audit log of every action, thresholds, themes, optional sound, reset data |

## 🎨 Experience

- Deep navy-black HUD design: animated hex grid, particles, scan lines, glassmorphism panels, glowing borders, angled corners, HUD brackets
- Neon cyan + magenta, green/amber/red risk colours
- Orbitron headings, Rajdhani text, JetBrains Mono data
- Skippable boot-up screen, radar sweep, glitch effect on critical alerts, counting numbers, live ticker
- Collapsible sidebar, command palette (**Ctrl+K**), toast alerts
- Optional sound effects (off by default)
- Themes: **Cyber Blue**, **Matrix Green**, **Red Alert**
- Fully responsive, keyboard accessible, respects reduced-motion settings

## 🚀 Run it

No build step, no backend, no dependencies to install:

```bash
# Option 1 — just open the file
open index.html

# Option 2 — serve it locally
python3 -m http.server 8000
# then visit http://localhost:8000
```

Or use the [live demo](https://itspsr.github.io/aegis-bank-cyber-defense/) on GitHub Pages.

## 🧠 How detection works

Detection engines are modular and commented, kept separate from the UI code in `index.html`:

- **Fraud scoring** — amount vs. the customer's average, new device, new location, odd hour, rapid repeat payments, new beneficiary. Every score is explained factor by factor.
- **Login guard** — sliding-window failure counting, one password across many accounts, impossible travel between locations, unknown devices.
- **Phishing analysis** — text-only checks (look-alike domains, IP links, shorteners, urgency/OTP/KYC/lottery wording). Links are analysed as text and **never fetched or opened**.
- **Log analysis** — pattern matching for SQL injection, XSS, path traversal, floods and repeated auth failures, each with a suggested defence.

## ⚠️ Important: demo — simulated data

**Prototype limits — read before use:**

- This is a **training / demonstration prototype for a fictional bank**, not a real security product.
- All data is simulated in the browser. State is in-memory and **resets on reload**; nothing is sent to any server.
- It **never scans, contacts or attacks real systems**, and the Attack Simulator generates fake events inside the app only.
- Detection rules are simplified teaching models. They are **not** a substitute for a real bank's fraud, authentication or SOC systems, and scores here prove nothing about any real transaction, message or log.
- **Never enter real banking details** (account numbers, card numbers, OTPs, PINs, passwords) into this app.

## 🤝 Support

AEGIS is free and open source. If it helped you learn or teach bank cyber defence, consider supporting development:

- ♥ [GitHub Sponsors](https://github.com/sponsors/itspsr)
- ☕ [Ko-fi](https://ko-fi.com/bharatboxcloud)
- 🍵 [Buy Me a Coffee](https://buymeacoffee.com/Bharatboxcloud)

## 📄 License

[MIT](LICENSE) © Pratik Kumar ([@itspsr](https://github.com/itspsr))

---

**Keywords:** bank cyber security, fraud detection, phishing checker, login guard, brute force detection, log analyzer, SQL injection detection, XSS detection, incident response, security operations center, SOC dashboard, UPI fraud, scam checker, cyber defence training, security prototype
