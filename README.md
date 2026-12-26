# 🛡️ AEGIS – Bank Cyber Defense Command Center

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-GitHub-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/Ko--fi-Support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support-ffdd00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/Bharatboxcloud)
[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)
[![Real data](https://img.shields.io/badge/REAL%20ANONYMISED%20DATA-ULB%202013-green.svg)](#-real-dataset-no-demo-seed)

**A defensive security command center running on real anonymised bank-fraud data** — fraud detection, login guarding, phishing checks, log analysis, incident management and training in one local-only web app. No backend, no uploads, no tracking: everything runs inside your browser.

**▶️ Live app:** https://itspsr.github.io/aegis-bank-cyber-defense/
**📊 Full-dataset report:** [REPORT.md](REPORT.md) · **🗂️ Sample data:** [data/ulb-creditcard-sample.csv](data/ulb-creditcard-sample.csv)

---

## 📊 Real dataset, no demo seed

Since v3, AEGIS has **no simulated seed data** — no fake customers, transactions, logins or incidents. On first run it loads the real **ULB / Worldline credit-card fraud dataset** (Machine Learning Group, Université Libre de Bruxelles; 284,807 anonymised European card transactions, September 2013, 492 labelled fraud = **0.173%**; licence **DbCL-1.0**; [Kaggle listing](https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud)). The badge on every page reads **REAL ANONYMISED DATA – ULB 2013**; once you import or add your own data it flips to **LOCAL DATA – STAYS IN YOUR BROWSER**.

- **Enriched sample, disclosed:** the app embeds **4,000 rows — all 492 fraud + 3,508 legitimate (fixed seed 42) = 12.3% fraud vs 0.173% in the full data**. That enrichment is stated wherever sample counts appear; the sample rate is never presented as the real rate. Same sample: [`data/ulb-creditcard-sample.csv`](data/ulb-creditcard-sample.csv) ([column mapping](data/README.md)).
- **Dataset replay, not a fake live stream:** Fraud Detector replays the real sample rows in elapsed-time order (play/pause/speed). Every row shows the engine verdict **next to its true dataset label** (Fraud/Legit), amounts in **€**, and Day + elapsed clock. Device/location/beneficiary are shown as **“Not in dataset”** — the ULB data is PCA-anonymised (V1–V28), so those factors are never invented.
- **Honest empty states:** Login Guard, Customer Profiles and Incident Center start empty because the dataset contains no logins, identities or incidents. Import/add your own data and they come alive. Settings offers **Restore ULB dataset** and **Clear all — empty workspace** (no demo seed comes back).
- **Full-data report built in:** the Reports page and [REPORT.md](REPORT.md) analyse **all 284,807 rows** (file SHA-256 verified: `76274b69…51a89`): amount bands, elapsed-hour fraud rates, anonymised-feature separation, and the explainable AEGIS scoring rule evaluated against true labels — **OTP ≥40: precision 4.94%, recall 71.95%; Hold ≥70: precision 67.57%, recall 15.24%**. Downloadable as Markdown/CSV/JSON, plus a printable view.
- **Realistic globe:** dotted-landmass Earth (hand-encoded continent outlines, orthographic projection, day/night terminator, atmosphere rim, specular highlight, graticule, stars, DPR-aware, reduced-motion aware, hover to pause). Europe — the dataset origin — is highlighted; markers/arcs are labelled **schematic** because the dataset has no geo locations. No external images or textures.

The Attack Simulator remains the **only** synthetic-event source, clearly labelled training-only, so the real dataset is never polluted with invented attacks. Academy lessons/quiz also remain.

## ✨ Modules

| # | Module | What it does |
|---|--------|--------------|
| 1 | **Command Center** | Sample/full-data KPIs with enrichment disclosure, explained security score, realistic Europe-highlighted globe, event feed, full-data elapsed-hour fraud chart, verdict mix, top-5 riskiest transactions |
| 2 | **Fraud Detector** | ULB dataset replay (play/pause/speed) + your imported UPI/card/net-banking/ATM data; factor-by-factor scoring (dataset rule for ULB rows), Allow/OTP/Hold, engine-vs-label, approve/block (saved as local overrides), manual test, search/filters, CSV export |
| 3 | **Login Guard** | Starts empty (no logins in ULB data). Import login events → brute-force, credential-stuffing, impossible-travel, new-device detection, auto-lock countdowns, allow/block lists, sessions |
| 4 | **Phishing & Scam Checker** | Text-only URL/SMS/email/UPI analysis with highlighted warning signs — **pasted links are never opened** |
| 5 | **Log Analyzer** | Upload/paste/sample logs → SQLi, XSS, traversal, probing, flood, auth-failure findings with suggested defences |
| 6 | **Attack Simulator** | Training-only synthetic scenarios with timed defence reactions; zero network traffic |
| 7 | **Incident Center** | Starts empty; incidents from your actions/simulations/imports, with priority, assignee, notes, checklists |
| 8 | **Customer Profiles** | Starts empty (anonymised cohort has no identities); add/import customers, masked accounts, freeze/unfreeze |
| 9 | **Rule Builder** | IF → THEN rules that actually fire on dataset/manual/imported transactions; back-test before enabling |
| 10 | **Reports** | Full-284,807-row ULB report + workspace sample summary, charts, Markdown/CSV/JSON export, printable view |
| 11 | **Academy** | Bank-fraud lessons + scored quiz |
| 12 | **Settings & Roles** | Admin/Analyst/Viewer permissions, thresholds that drive engines, themes, sound, audit log, backup/restore, Restore ULB / Clear-all |

## 💾 Persistence & your data

- Versioned `localStorage` store (`aegis-v3-state`). The ULB sample is re-derived from embedded rows on load — only your imported/added data, settings, histories, audit log and approve/block overrides on dataset rows are saved. Everything survives reloads; nothing is uploaded.
- **v2 note:** v2 demo-era state/backups are intentionally **not migrated** — v3 starts from the real ULB dataset. Export a v2 backup before upgrading if you need old demo data.
- **Import formats** (parsed locally, max 5 MB, bad rows skipped/counted, imported text escaped):
  - Transactions CSV/JSON: `timestamp,customer,amount,channel,device,location,beneficiary` — plus optional `label,elapsed_seconds,v14` for ULB-format rows (scored by the dataset engine).
  - Login events CSV/JSON: `timestamp,account,ip,device,location,result`.
  - Logs: `.log` / `.txt` / `.csv` upload or paste.
- **Backup/restore:** full-workspace JSON export; import validates app/version/shape and confirms before replacing.

## 🚀 Run it

No build step, no backend:

```bash
open index.html
# or
python3 -m http.server 8000   # then http://localhost:8000
```

Or use the [live app](https://itspsr.github.io/aegis-bank-cyber-defense/).

## ⚠️ Important limits — read before use

- **2013, Europe, two days, PCA-anonymised.** Do not generalise fraud rates or patterns to today's payments (especially not UPI/India). V1–V28 meanings are undisclosed; there is no customer/device/location/merchant information.
- **Elapsed time only** — exact clock times are unpublished; “hour” means elapsed-time hour.
- **Enriched sample** — 12.3% fraud in-app vs 0.173% full data. Always use [REPORT.md](REPORT.md) full-data numbers when quoting.
- **Teaching baseline, not a production model.** The explainable rule's full-data precision/recall are published above and in REPORT.md.
- **Not connected to any real bank.** AEGIS never scans, contacts or attacks real systems, never opens pasted links, and must not be used for decisions about real people or payments.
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
