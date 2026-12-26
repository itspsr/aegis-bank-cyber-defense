# Security Policy

## Supported version

Only the latest `main` branch (and the live GitHub Pages deployment built
from it) is supported. There are no maintained release branches.

## Reporting a vulnerability

Please report security issues in AEGIS itself via GitHub:

- **Preferred:** [GitHub Security Advisories](https://github.com/itspsr/aegis-bank-cyber-defense/security/advisories/new)
  (private disclosure)
- Or open an [issue](https://github.com/itspsr/aegis-bank-cyber-defense/issues)
  for non-sensitive bugs.

Machine-readable contact details are in
[`.well-known/security.txt`](.well-known/security.txt).
Preferred languages: English, Hindi. There is no security email address —
please do not send reports to any address claiming to be one.

Please include: what you found, steps to reproduce, and the impact you
believe it has. Do not include real banking credentials, customer PII, or
data from any real bank in a report.

## Scope — what AEGIS is and is not

AEGIS is a **defensive, local-only** tool:

- It runs entirely in your browser (static app + one same-origin JSON
  feed + PWA service worker caching the shell/last feed data). Your
  imported/added data stays in `localStorage` and is never uploaded,
  except the two explicit lookups described under Built-in protections.
- It is **not connected to any real bank** and cannot block attackers on
  any bank's server. The Blocklist / Firewall module only *generates*
  rules for a server you own or are authorised to administer; you review
  and apply them yourself.
- It never scans, contacts, or attacks third-party systems, and pasted
  links are analysed as text only (never opened).

- Threat-intel lookups search the hourly same-origin feed file locally;
  indicators are never probed, resolved, or fetched, and phishing URLs
  are stored/shown defanged.

Out of scope: vulnerabilities in third-party data feeds (ransomware.live,
abuse.ch, CISA), the ULB dataset itself, and reports asking AEGIS to act
against a real bank's infrastructure — it cannot and will not.

## Built-in protections (summary)

- Strict Content-Security-Policy. `connect-src` allows `'self'` plus
  exactly two user-triggered lookup hosts: `https://api.pwnedpasswords.com`
  (Password Breach Checker — k-anonymity: only the first 5 hex chars of a
  locally computed SHA-1 are sent; the password/full hash never leave the
  browser and are never stored or logged) and `https://cloudflare-dns.com`
  (Domain Security Checker — public DNS TXT/MX queries via DNS-over-HTTPS
  for a domain the user enters; no port scans or probing). Plus Google
  Fonts for type. `referrer: no-referrer`.
- XSS escaping of all feed/imported/user strings; prototype-pollution
  guard on JSON imports; CSV formula-injection escaping on exports;
  control-character stripping before rendering/exporting rules.
- Optional workspace PIN lock (salted PBKDF2-HMAC-SHA256 hash only).
  Honest limit: the PIN does **not** encrypt `localStorage`.
- Tamper-evident, SHA-256 hash-chained audit log with in-app verification.
- Optional AES-GCM-256 encrypted workspace backup (PBKDF2-HMAC-SHA256
  passphrase derivation; passphrase never stored).
- Firewall rule export gated by an explicit authorisation checkbox;
  rules are built only from strictly validated indicators, with
  private/reserved ranges excluded unless explicitly overridden, a
  never-block allowlist, expiry, and rollback commands in every export.

- Login & local accounts: demo account (`demo` / `demo123`) is public by
  design and read-only (handler-level denial of imports, exports,
  settings, rule copy/download, backup/restore and the Admin Panel;
  demo workspace never persists). The admin identity has **no preset
  password in code** — it is set on first run and stored only as a
  salted PBKDF2-HMAC-SHA256 hash (210,000 iterations), as are local
  user passwords; comparisons are constant-time and plaintext
  passwords are never stored, logged, or included in backups.
  Sessions use random tokens with only the SHA-256 hash at rest;
  password changes invalidate other sessions. Five failed logins
  trigger escalating lockouts (30s / 2min / 10min) per account.
- Honest limit: this is a **client-side gate, not server auth**. There
  is no backend, so accounts/sessions/activity/manual payment entries
  exist only in the browser's `localStorage`; anyone with the browser
  profile can bypass UI gates or read local data. Real protection is
  device security + PIN lock + encrypted backups. GitHub Pages cannot
  set `X-Frame-Options`, and CSP `frame-ancestors` is ignored when
  delivered via `<meta>`, so clickjacking protection is limited on
  this host — serve AEGIS behind a real web server with
  `X-Frame-Options: DENY` / `frame-ancestors 'none'` headers if that
  matters for your deployment.
