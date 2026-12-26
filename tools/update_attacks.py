#!/usr/bin/env python3
"""AEGIS hourly live cyber-attack feed updater (Python stdlib only).

Fetches three public, no-API-key threat feeds server-side (run by the
hourly GitHub Actions workflow, or manually) and writes
data/live-attacks.json, which the static AEGIS app fetches same-origin.

Sources
-------
1. Ransomware.live  - claimed ransomware victims / cyberattacks.
   These are UNVERIFIED claims scraped from leak sites, not confirmed
   breaches. Only victim/group/country/date/activity are kept; leak
   (onion) URLs, descriptions, screenshots and domains are NEVER stored.
2. abuse.ch Feodo Tracker - botnet C2 servers. Aggregated by country
   and malware family for the globe, plus a capped c2_indicators list
   of the public IOC IPs (online first) so the AEGIS Blocklist module
   can offer them as candidate firewall-block entries. These are
   public indicators of compromise published for defensive blocking;
   admins must still verify before blocking (shared hosting / recycled
   IPs cause false positives).
3. CISA Known Exploited Vulnerabilities (KEV) catalog (public domain).

Behaviour
---------
- Each source is optional: one failing does not break the update, and
  that source's slice is carried over from the previous output file
  (last-good) when available, marked ok=false with the error.
- If every source fails, the existing file is left untouched and the
  script exits non-zero.
- Output is written atomically (temp file + rename), deterministic key
  order, and kept under 200 KB.
- Country coordinates are country centroids (approximate) from the
  embedded ISO2 table; unknown codes are bucketed as "Unknown" with no
  invented coordinates (lat/lon null, excluded from globe markers).
"""

import argparse
import ipaddress
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

UA = "AEGIS-Bank-Cyber-Defense/1.0 (+https://github.com/itspsr/aegis-bank-cyber-defense)"
TIMEOUT = 30
MAX_BYTES = 200 * 1024

URLS = {
    "ransomware_victims": "https://api.ransomware.live/v2/recentvictims",
    "ransomware_attacks": "https://api.ransomware.live/v2/recentcyberattacks",
    # Public bulk data file; used only if the v2 API is unreachable
    # (it returned 404 from some networks in Dec 2026). Same whitelist:
    # post_url (onion), website and description are never stored.
    "ransomware_posts": "https://data.ransomware.live/posts.json",
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
    "kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}

# ISO2 -> (name, centroid lat, centroid lon). Approximate country centroids.
COUNTRIES = {
    "US": ("United States", 39.8, -98.6), "CA": ("Canada", 56.1, -106.3),
    "MX": ("Mexico", 23.6, -102.6), "BR": ("Brazil", -14.2, -51.9),
    "AR": ("Argentina", -38.4, -63.6), "CL": ("Chile", -35.7, -71.5),
    "CO": ("Colombia", 4.6, -74.1), "PE": ("Peru", -9.2, -75.0),
    "VE": ("Venezuela", 6.4, -66.6), "EC": ("Ecuador", -1.8, -78.2),
    "BO": ("Bolivia", -16.3, -63.6), "PY": ("Paraguay", -23.4, -58.4),
    "UY": ("Uruguay", -32.5, -55.8), "CR": ("Costa Rica", 9.7, -84.0),
    "PA": ("Panama", 8.5, -80.8), "GT": ("Guatemala", 15.5, -90.3),
    "DO": ("Dominican Republic", 18.7, -70.2), "PR": ("Puerto Rico", 18.2, -66.5),
    "GB": ("United Kingdom", 54.0, -2.5), "IE": ("Ireland", 53.4, -8.2),
    "FR": ("France", 46.6, 2.5), "DE": ("Germany", 51.1, 10.4),
    "ES": ("Spain", 40.2, -3.6), "PT": ("Portugal", 39.6, -8.0),
    "IT": ("Italy", 42.8, 12.8), "NL": ("Netherlands", 52.2, 5.3),
    "BE": ("Belgium", 50.6, 4.6), "LU": ("Luxembourg", 49.8, 6.1),
    "CH": ("Switzerland", 46.8, 8.2), "AT": ("Austria", 47.6, 14.1),
    "PL": ("Poland", 51.9, 19.4), "CZ": ("Czechia", 49.8, 15.5),
    "SK": ("Slovakia", 48.7, 19.7), "HU": ("Hungary", 47.2, 19.5),
    "RO": ("Romania", 45.9, 25.0), "BG": ("Bulgaria", 42.8, 25.5),
    "GR": ("Greece", 39.1, 21.8), "HR": ("Croatia", 45.3, 16.4),
    "RS": ("Serbia", 44.0, 20.8), "BA": ("Bosnia and Herzegovina", 43.9, 17.7),
    "SI": ("Slovenia", 46.1, 14.8), "MK": ("North Macedonia", 41.6, 21.7),
    "AL": ("Albania", 41.2, 20.2), "ME": ("Montenegro", 42.7, 19.4),
    "SE": ("Sweden", 62.2, 15.0), "NO": ("Norway", 64.6, 11.5),
    "DK": ("Denmark", 56.3, 9.5), "FI": ("Finland", 64.0, 26.0),
    "IS": ("Iceland", 65.0, -18.7), "EE": ("Estonia", 58.7, 25.0),
    "LV": ("Latvia", 56.9, 24.6), "LT": ("Lithuania", 56.0, 23.9),
    "UA": ("Ukraine", 48.4, 31.2), "BY": ("Belarus", 53.7, 28.0),
    "RU": ("Russia", 60.0, 90.0), "MD": ("Moldova", 47.4, 28.4),
    "TR": ("Türkiye", 39.0, 35.2), "CY": ("Cyprus", 35.0, 33.0),
    "MT": ("Malta", 35.9, 14.4), "IN": ("India", 21.1, 78.4),
    "PK": ("Pakistan", 30.4, 69.3), "BD": ("Bangladesh", 23.7, 90.4),
    "LK": ("Sri Lanka", 7.9, 80.8), "NP": ("Nepal", 28.4, 84.1),
    "CN": ("China", 35.0, 104.9), "HK": ("Hong Kong", 22.3, 114.2),
    "TW": ("Taiwan", 23.7, 121.0), "JP": ("Japan", 36.2, 138.3),
    "KR": ("South Korea", 36.5, 127.9), "SG": ("Singapore", 1.35, 103.8),
    "MY": ("Malaysia", 4.2, 102.2), "ID": ("Indonesia", -2.2, 118.0),
    "TH": ("Thailand", 15.9, 101.0), "VN": ("Vietnam", 14.1, 108.3),
    "PH": ("Philippines", 12.9, 121.8), "MM": ("Myanmar", 21.9, 96.0),
    "KH": ("Cambodia", 12.7, 105.0), "AU": ("Australia", -25.3, 133.8),
    "NZ": ("New Zealand", -41.8, 172.8), "AE": ("UAE", 24.2, 54.3),
    "SA": ("Saudi Arabia", 24.6, 45.1), "QA": ("Qatar", 25.3, 51.2),
    "KW": ("Kuwait", 29.3, 47.5), "OM": ("Oman", 21.5, 57.0),
    "BH": ("Bahrain", 26.0, 50.6), "IL": ("Israel", 31.0, 34.9),
    "JO": ("Jordan", 31.2, 36.6), "LB": ("Lebanon", 33.9, 35.9),
    "IQ": ("Iraq", 33.2, 44.4), "IR": ("Iran", 32.4, 53.7),
    "EG": ("Egypt", 26.8, 30.8), "NG": ("Nigeria", 9.1, 8.7),
    "ZA": ("South Africa", -29.0, 24.7), "KE": ("Kenya", 0.5, 37.9),
    "MA": ("Morocco", 31.8, -6.0), "DZ": ("Algeria", 28.0, 1.7),
    "TN": ("Tunisia", 33.9, 9.6), "GH": ("Ghana", 7.9, -1.2),
    "ET": ("Ethiopia", 9.1, 40.5), "AO": ("Angola", -12.3, 17.6),
    "TZ": ("Tanzania", -6.4, 34.9), "UG": ("Uganda", 1.4, 32.4),
    "KZ": ("Kazakhstan", 48.2, 66.9), "UZ": ("Uzbekistan", 41.4, 64.6),
    "GE": ("Georgia", 42.3, 43.7), "AM": ("Armenia", 40.1, 44.9),
    "AZ": ("Azerbaijan", 40.1, 47.6),
}


def clean(value, limit=120):
    """Whitelist-sanitise a feed string (attacker-controlled text)."""
    if value is None:
        return ""
    text = "".join(ch for ch in str(value) if ch >= " " and ch != "\x7f")
    return text.strip()[:limit]


def parse_date(value):
    """Parse ISO-ish feed dates to aware UTC datetime, else None."""
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    for candidate in (text, text[:19], text[:10]):
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return None


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        raw = resp.read(40 * 1024 * 1024)
    return json.loads(raw.decode("utf-8", "replace"))


def country_entry(code):
    code = clean(code, 2).upper()
    if code in COUNTRIES:
        name, lat, lon = COUNTRIES[code]
        return code, name, lat, lon
    return "??", "Unknown", None, None


# ---------------------------------------------------------------- sources
def fetch_ransomware(now):
    """Claimed victims from ransomware.live (unverified leak-site claims)."""
    rows, errors = [], []
    # Primary: bulk posts file — a consistent 14-day window every run.
    # (The v2 API returns only the newest ~100 records, which made the
    # 24h/7d totals jump depending on which endpoint answered.)
    try:
        data = fetch_json(URLS["ransomware_posts"])
        if not isinstance(data, list):
            raise ValueError("unexpected shape: %s" % type(data).__name__)
        cutoff = now - timedelta(days=14)
        rows = [r for r in data if isinstance(r, dict)
                and (parse_date(r.get("discovered") or r.get("published"))
                     or datetime.min.replace(tzinfo=timezone.utc)) >= cutoff]
    except Exception as exc:  # noqa: BLE001 - per-source isolation
        errors.append("ransomware_posts: %s" % exc)
    if not rows:
        # Fallback: v2 API endpoints (newest records only).
        for key in ("ransomware_victims", "ransomware_attacks"):
            try:
                data = fetch_json(URLS[key])
                if isinstance(data, dict):
                    data = data.get("data") or data.get("victims") or []
                if not isinstance(data, list):
                    raise ValueError("unexpected shape: %s" % type(data).__name__)
                rows.extend(r for r in data if isinstance(r, dict))
            except Exception as exc:  # noqa: BLE001
                errors.append("%s: %s" % (key, exc))
    if not rows:
        raise RuntimeError("; ".join(errors) or "no rows returned")

    victims, seen = [], set()
    for r in rows:
        victim = clean(r.get("victim") or r.get("victim_name")
                       or r.get("post_title") or r.get("name"))
        group = clean(r.get("group") or r.get("group_name"), 60)
        if not victim:
            continue
        when = parse_date(r.get("attackdate") or r.get("discovered")
                          or r.get("date") or r.get("published"))
        code, name, lat, lon = country_entry(r.get("country"))
        dedupe = (victim.lower(), group.lower(),
                  when.date().isoformat() if when else "")
        if dedupe in seen:
            continue
        seen.add(dedupe)
        # Whitelist only: never claim_url/description/screenshot/domain.
        victims.append({
            "victim": victim, "group": group or "unknown",
            "country": code, "country_name": name,
            "date": when.date().isoformat() if when else "",
            "activity": clean(r.get("activity") or r.get("sector"), 60),
            "_when": when, "_lat": lat, "_lon": lon,
        })
    victims.sort(key=lambda v: v["_when"] or datetime.min.replace(tzinfo=timezone.utc),
                 reverse=True)
    day_ago, week_ago = now - timedelta(days=1), now - timedelta(days=7)
    by_country = Counter(v["country"] for v in victims
                         if v["_when"] and v["_when"] >= week_ago)
    return {
        "count": len(victims),
        "victims_24h": sum(1 for v in victims if v["_when"] and v["_when"] >= day_ago),
        "victims_7d": sum(1 for v in victims if v["_when"] and v["_when"] >= week_ago),
        "by_country": dict(by_country),
        "recent": [{k: v[k] for k in
                    ("victim", "group", "country", "country_name", "date", "activity")}
                   for v in victims[:30]],
    }


def fetch_feodo(now):
    """Botnet C2 servers from abuse.ch Feodo Tracker.

    Counts by country/malware for the globe, plus c2_indicators: the
    public IOC IPs (validated, online first, then most recently seen,
    capped at 200) for the Blocklist / Firewall module. Hostnames and
    ASN names from the feed are not stored.
    """
    data = fetch_json(URLS["feodo"])
    if not isinstance(data, list):
        raise ValueError("unexpected shape: %s" % type(data).__name__)
    rows = [r for r in data if isinstance(r, dict)]
    online = [r for r in rows
              if clean(r.get("status"), 20).lower() == "online"]
    by_country = Counter(country_entry(r.get("country"))[0] for r in online)
    by_malware = Counter(clean(r.get("malware"), 60) or "unknown" for r in online)
    indicators = []
    for r in rows:
        try:
            ip = str(ipaddress.ip_address(clean(r.get("ip_address"), 45)))
        except ValueError:
            continue  # never publish an unvalidated indicator
        try:
            port = int(r.get("port"))
            if not 1 <= port <= 65535:
                port = None
        except (TypeError, ValueError):
            port = None
        last_online = parse_date(r.get("last_online"))
        indicators.append({
            "ip": ip,
            "port": port,
            "malware": clean(r.get("malware"), 60) or "unknown",
            "country": country_entry(r.get("country"))[0],
            "status": clean(r.get("status"), 20).lower() or "unknown",
            "last_online": last_online.date().isoformat() if last_online else "",
        })
    # Online first, then most recently seen; dedupe by IP keeping best.
    indicators.sort(key=lambda i: (i["status"] != "online",
                                   _neg_date(i["last_online"]), i["ip"]))
    seen, deduped = set(), []
    for ind in indicators:
        if ind["ip"] in seen:
            continue
        seen.add(ind["ip"])
        deduped.append(ind)
    return {
        "count": len(data),
        "c2_online": len(online),
        "c2_total": len(data),
        "by_country": dict(by_country),
        "by_malware": dict(by_malware.most_common(12)),
        "indicators": deduped[:200],
    }


def _neg_date(iso):
    """Sort key: later ISO dates first (empty dates last)."""
    dt = parse_date(iso)
    return -dt.timestamp() if dt else float("inf")


def fetch_kev(now):
    """Recent CISA Known Exploited Vulnerabilities additions."""
    data = fetch_json(URLS["kev"])
    rows = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise ValueError("unexpected shape: no vulnerabilities list")
    recent = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        when = parse_date(r.get("dateAdded"))
        if not when or when < now - timedelta(days=14):
            continue
        recent.append({
            "cve": clean(r.get("cveID"), 30),
            "vendor": clean(r.get("vendorProject"), 60),
            "product": clean(r.get("product"), 80),
            "date_added": when.date().isoformat(),
            "ransomware_use": clean(r.get("knownRansomwareCampaignUse"), 20),
            "_when": when,
        })
    recent.sort(key=lambda v: v["_when"], reverse=True)
    return {
        "count": len(rows),
        "kev_7d": sum(1 for v in recent if v["_when"] >= now - timedelta(days=7)),
        "kev_14d": len(recent),
        "recent": [{k: v[k] for k in
                    ("cve", "vendor", "product", "date_added", "ransomware_use")}
                   for v in recent[:20]],
    }


FETCHERS = {
    "ransomware_live": fetch_ransomware,
    "feodo_tracker": fetch_feodo,
    "cisa_kev": fetch_kev,
}


def last_good_slice(previous, source):
    """Recover a failed source's slice from the previous output file."""
    if not previous:
        return None
    totals = previous.get("totals", {})
    by_country = previous.get("by_country", [])
    if source == "ransomware_live":
        return {"count": previous.get("sources", {}).get(source, {}).get("count", 0),
                "victims_24h": totals.get("victims_24h", 0),
                "victims_7d": totals.get("victims_7d", 0),
                "by_country": {c["code"]: c.get("victims", 0) for c in by_country
                               if c.get("victims")},
                "recent": previous.get("recent_victims", [])}
    if source == "feodo_tracker":
        return {"count": previous.get("sources", {}).get(source, {}).get("count", 0),
                "c2_online": totals.get("c2_online", 0),
                "c2_total": totals.get("c2_total", 0),
                "by_country": {c["code"]: c.get("c2", 0) for c in by_country
                               if c.get("c2")},
                "by_malware": previous.get("c2_by_malware", {}),
                "indicators": previous.get("c2_indicators", [])}
    if source == "cisa_kev":
        return {"count": previous.get("sources", {}).get(source, {}).get("count", 0),
                "kev_7d": totals.get("kev_7d", 0),
                "kev_14d": totals.get("kev_14d", 0),
                "recent": previous.get("kev_recent", [])}
    return None


# Daily totals history: one entry per UTC date, carried forward from the
# previous output, capped at the last 90 days. Only real totals from an
# actual run are ever recorded -- past days are never invented/backfilled.
HISTORY_FIELDS = ("victims_24h", "victims_7d", "phishing_domains",
                  "kev_7d", "c2_online", "breaches_30d", "indicators_loaded")
HISTORY_MAX_ENTRIES = 90


def _history_int(value):
    """Return a sanitised non-negative int, or None if not a valid count."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int):
        return None
    return max(0, min(value, 10 ** 9))


def _sanitise_history_entry(entry):
    """Validate one carried history entry; return a clean copy or None."""
    if not isinstance(entry, dict):
        return None
    date = entry.get("date")
    if not isinstance(date, str):
        return None
    try:
        parsed = datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        return None
    if parsed.strftime("%Y-%m-%d") != date:  # reject e.g. 2026-2-3
        return None
    clean_entry = {"date": date}
    for field in HISTORY_FIELDS:
        value = _history_int(entry.get(field))
        if value is None:
            return None
        clean_entry[field] = value
    return clean_entry


def build_history(now, previous, totals):
    """Carry forward valid previous history and upsert today's totals.

    One entry per UTC date (a same-date entry is replaced by the latest
    run's totals), sorted ascending by date, capped at the last 90.
    """
    by_date = {}
    carried = (previous or {}).get("history")
    if isinstance(carried, list):
        for entry in carried:
            clean_entry = _sanitise_history_entry(entry)
            if clean_entry is not None:
                by_date[clean_entry["date"]] = clean_entry
    today = now.astimezone(timezone.utc).strftime("%Y-%m-%d")
    entry = {"date": today}
    for field in HISTORY_FIELDS:
        entry[field] = _history_int(totals.get(field)) or 0
    by_date[today] = entry
    return [by_date[date] for date in sorted(by_date)][-HISTORY_MAX_ENTRIES:]


def build(now, previous):
    sources, slices, any_ok = {}, {}, False
    for name, fetcher in FETCHERS.items():
        try:
            slices[name] = fetcher(now)
            any_ok = True
            sources[name] = {"ok": True, "fetched_at": now.isoformat(),
                             "count": slices[name]["count"]}
        except Exception as exc:  # noqa: BLE001 - per-source isolation
            carried = last_good_slice(previous, name)
            if carried is not None:
                slices[name] = carried
            sources[name] = {"ok": False, "fetched_at": now.isoformat(),
                             "count": (carried or {}).get("count", 0),
                             "error": clean(exc, 200),
                             "carried_over": carried is not None}
    intel_registry, intel, intel_ok = build_intel(now, previous, slices)
    if not any_ok and not intel_ok:
        return None
    any_ok = any_ok or intel_ok

    victims_by = (slices.get("ransomware_live") or {}).get("by_country", {})
    c2_by = (slices.get("feodo_tracker") or {}).get("by_country", {})
    merged = []
    for code in sorted(set(victims_by) | set(c2_by)):
        _, name, lat, lon = country_entry(code) if code != "??" else ("??", "Unknown", None, None)
        v, c = int(victims_by.get(code, 0)), int(c2_by.get(code, 0))
        merged.append({"code": code, "name": name, "lat": lat, "lon": lon,
                       "victims": v, "c2": c, "total": v + c})
    merged.sort(key=lambda c: (-c["total"], c["code"]))

    rw = slices.get("ransomware_live") or {}
    fe = slices.get("feodo_tracker") or {}
    kev = slices.get("cisa_kev") or {}
    totals = {
        "victims_24h": rw.get("victims_24h", 0),
        "victims_7d": rw.get("victims_7d", 0),
        "c2_online": fe.get("c2_online", 0),
        "c2_total": fe.get("c2_total", 0),
        "kev_7d": kev.get("kev_7d", 0),
        "kev_14d": kev.get("kev_14d", 0),
        "sources_live": sum(1 for r in _full_registry(sources, intel_registry) if r["ok"]),
        "sources_total": len(SOURCE_META),
        "indicators_loaded": len(intel.get("ip_index", {})),
        "phishing_domains": (intel.get("phishing") or {}).get("total_domains", 0),
        "breaches_30d": (intel.get("breaches") or {}).get("added_30d", 0),
    }
    return {
        "generated_at": now.isoformat(),
        "note": ("Claimed ransomware victims are unverified leak-site claims "
                 "(ransomware.live), not confirmed breaches. C2 counts are "
                 "online botnet command-and-control servers (abuse.ch Feodo "
                 "Tracker); c2_indicators lists their public IOC IPs for "
                 "defensive blocklists — verify before blocking. "
                 "KEV = CISA Known Exploited Vulnerabilities."),
        "sources": sources,
        "totals": totals,
        "history": build_history(now, previous, totals),
        "by_country": merged[:60],
        "recent_victims": rw.get("recent", [])[:30],
        "kev_recent": kev.get("recent", [])[:20],
        "c2_by_malware": fe.get("by_malware", {}),
        "c2_indicators": (fe.get("indicators") or [])[:200],
        "source_registry": _full_registry(sources, intel_registry),
        "intel": intel,
    }


def _full_registry(core_sources, intel_registry):
    by_id = {r["id"]: r for r in intel_registry}
    out = []
    for sid, name, category, url, attribution in SOURCE_META:
        info = core_sources.get(sid) or by_id.get(sid) or {}
        out.append({"id": sid, "name": name, "category": category,
                    "url": url, "attribution": attribution,
                    "ok": bool(info.get("ok")),
                    "fetched_at": info.get("fetched_at", ""),
                    "count": info.get("count", 0),
                    **({"error": info["error"]} if info.get("error") else {}),
                    **({"carried_over": True} if info.get("carried_over") else {}),
                    **({"cached": True} if info.get("cached") else {})})
    return out


def write_atomic(path, payload):
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > MAX_BYTES:
        intel = dict(payload.get("intel") or {})
        intel["ip_index"] = dict(list(intel.get("ip_index", {}).items())[:12000])
        phish = dict(intel.get("phishing") or {})
        phish["domains"] = phish.get("domains", [])[:5000]
        intel["phishing"] = phish
        payload = dict(payload, intel=intel)
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return len(text.encode("utf-8")) + 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", default=None,
                        help="output JSON path (default: <repo>/data/live-attacks.json)")
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parent.parent
    out = Path(args.output) if args.output else repo / "data" / "live-attacks.json"

    previous = None
    if out.exists():
        try:
            previous = json.loads(out.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            previous = None

    now = datetime.now(timezone.utc).replace(microsecond=0)
    payload = build(now, previous)
    if payload is None:
        print("ERROR: all sources failed; %s left untouched" % out, file=sys.stderr)
        return 1
    size = write_atomic(out, payload)
    for name, info in payload["sources"].items():
        print("%s: %s (count=%s)%s" % (
            name, "OK" if info["ok"] else "FAILED", info["count"],
            "" if info["ok"] else " error=%s carried_over=%s"
            % (info.get("error", ""), info.get("carried_over"))))
    print("totals: %s" % json.dumps(payload["totals"]))
    print("wrote %s (%d bytes)" % (out, size))
    return 0



# ============================================================ mega feeds
# 16 additional public defensive feeds (19 sources total). Every feed
# is optional with per-source isolation + last-good carry-over from the
# previous file's "intel" section. Lookup data is capped and compact:
# IPs are aggregated into ip_index {ip: "source-codes"} prioritising
# multi-source IPs; CIDRs into cidr_index [[cidr, code]]; phishing
# domains capped with a deterministic sample. Full counts are kept in
# the source registry so caps are disclosed in the UI.
import hashlib
import re
import urllib.parse
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime

MAX_BYTES = 1500 * 1024

SOURCE_META = [
    # id, name, category, url, attribution/licence
    ("ransomware_live", "Ransomware.live claimed victims", "ransomware",
     "https://www.ransomware.live/", "ransomware.live — unverified leak-site claims"),
    ("feodo_tracker", "abuse.ch Feodo Tracker botnet C2", "botnet-c2",
     "https://feodotracker.abuse.ch/", "abuse.ch Feodo Tracker"),
    ("cisa_kev", "CISA Known Exploited Vulnerabilities", "vulnerability",
     "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
     "CISA KEV catalog (public domain)"),
    ("spamhaus_drop4", "Spamhaus DROP (IPv4)", "ip-blocklist",
     "https://www.spamhaus.org/drop/", "The Spamhaus Project — DROP list"),
    ("spamhaus_drop6", "Spamhaus DROPv6 (IPv6)", "ip-blocklist",
     "https://www.spamhaus.org/drop/", "The Spamhaus Project — DROPv6 list"),
    ("blocklist_de", "blocklist.de attacker IPs", "ip-blocklist",
     "https://www.blocklist.de/en/index.html", "blocklist.de"),
    ("cins_army", "CINS Army bad-guys list", "ip-blocklist",
     "https://cinsscore.com/", "CINS Score / Sentinel IPS"),
    ("tor_exits", "Tor exit nodes", "anonymity",
     "https://check.torproject.org/torbulkexitlist",
     "Tor Project — anonymity network, NOT inherently malicious"),
    ("ipsum", "ipsum (IPs on 3+ lists)", "ip-blocklist",
     "https://github.com/stamparm/ipsum", "ipsum by stamparm (MIT)"),
    ("phishing_db", "Phishing.Database active links", "phishing",
     "https://github.com/Phishing-Database/Phishing.Database",
     "Phishing.Database (community) — URLs stored defanged"),
    ("epss", "FIRST EPSS exploit probability", "vulnerability",
     "https://www.first.org/epss/", "FIRST EPSS"),
    ("hibp_breaches", "Have I Been Pwned breach catalogue", "breaches",
     "https://haveibeenpwned.com/", "Have I Been Pwned (CC BY 4.0)"),
    ("nvd_recent", "NVD recent CVEs (7 days)", "vulnerability",
     "https://nvd.nist.gov/", "NIST National Vulnerability Database"),
    ("news_bleeping", "BleepingComputer headlines", "news",
     "https://www.bleepingcomputer.com/", "BleepingComputer RSS"),
    ("news_thn", "The Hacker News headlines", "news",
     "https://thehackernews.com/", "The Hacker News RSS"),
    ("et_compromised", "Emerging Threats compromised IPs", "ip-blocklist",
     "https://rules.emergingthreats.net/", "Proofpoint Emerging Threats (open)"),
    ("firehol_level1", "Firehol level1 blocklist", "ip-blocklist",
     "https://iplists.firehol.org/", "Firehol blocklist-ipsets (attribution)"),
    ("binarydefense", "Binary Defense banlist", "ip-blocklist",
     "https://www.binarydefense.com/", "Binary Defense"),
    ("greensnow", "GreenSnow blocklist", "ip-blocklist",
     "https://greensnow.co/", "GreenSnow"),
]
IP_CODES = {"feodo_tracker": "F", "blocklist_de": "B", "cins_army": "C",
            "tor_exits": "T", "ipsum": "I", "et_compromised": "E",
            "binarydefense": "D", "greensnow": "G"}
CIDR_CODES = {"spamhaus_drop4": "S", "spamhaus_drop6": "6",
              "firehol_level1": "H"}
FEED_URLS = {
    "spamhaus_drop4": "https://www.spamhaus.org/drop/drop_v4.json",
    "spamhaus_drop6": "https://www.spamhaus.org/drop/drop_v6.json",
    "blocklist_de": "https://lists.blocklist.de/lists/all.txt",
    "cins_army": "https://cinsscore.com/list/ci-badguys.txt",
    "tor_exits": "https://check.torproject.org/torbulkexitlist",
    "ipsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
    "phishing_db": "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
    "et_compromised": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "binarydefense": "https://www.binarydefense.com/banlist.txt",
    "greensnow": "https://blocklist.greensnow.co/greensnow.txt",
}


def fetch_text(url, cap=30 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        raw = resp.read(cap)
    return raw.decode("utf-8", "replace")


def parse_ip_lines(text):
    ips = []
    for line in text.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if not token or token.startswith("#"):
            continue
        try:
            ips.append(str(ipaddress.ip_address(token)))
        except ValueError:
            continue
    return ips


def parse_cidr_lines(text):
    nets = []
    for line in text.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if not token or token.startswith("#"):
            continue
        try:
            nets.append(str(ipaddress.ip_network(token, strict=False)))
        except ValueError:
            continue
    return nets


def fetch_ip_list(source):
    ips = parse_ip_lines(fetch_text(FEED_URLS[source]))
    if not ips:
        raise ValueError("no valid IPs parsed")
    return len(ips), {"ips": sorted(set(ips))}


def fetch_spamhaus(source, previous, now):
    """Spamhaus DROP: refetch at most every 6h (terms: automated
    downloads at least 1 hour apart; we are stricter)."""
    prev_reg = {r["id"]: r for r in (previous or {}).get("source_registry", [])}
    prev_intel = (previous or {}).get("intel", {})
    fetched = parse_date((prev_reg.get(source) or {}).get("fetched_at"))
    cached = [n for n, c in prev_intel.get("cidr_index", [])
              if CIDR_CODES.get(source) == c] or None
    if cached and fetched and now - fetched < timedelta(hours=6):
        return len(cached), {"cidrs": cached, "cached": True,
                             "fetched_at": fetched.isoformat()}
    nets, note = [], ""
    for line in fetch_text(FEED_URLS[source]).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and row.get("cidr"):
            try:
                nets.append(str(ipaddress.ip_network(row["cidr"], strict=False)))
            except ValueError:
                continue
        elif isinstance(row, dict):
            note = clean(row.get("copyright") or row.get("date"), 160)
    if not nets:
        raise ValueError("no DROP ranges parsed")
    return len(nets), {"cidrs": sorted(set(nets)), "note": note}


def defang(url):
    return (url.replace("https://", "hxxps://").replace("http://", "hxxp://")
            .replace(".", "[.]"))


def fetch_phishing(now):
    text = fetch_text(FEED_URLS["phishing_db"], cap=40 * 1024 * 1024)
    urls = [l.strip() for l in text.splitlines()
            if l.strip().startswith(("http://", "https://"))]
    if not urls:
        raise ValueError("no phishing URLs parsed")
    domains = set()
    for u in urls:
        try:
            host = urllib.parse.urlsplit(u).hostname
        except ValueError:
            host = None
        if host:
            domains.add(host.lower().rstrip("."))
    # Deterministic sample of domains (hash order) capped at 10k.
    sampled = sorted(domains,
                       key=lambda d: hashlib.md5(d.encode()).hexdigest())[:10000]
    return len(urls), {
        "total_urls": len(urls), "total_domains": len(domains),
        "domains": sorted(sampled),
        "sample_defanged": [defang(clean(u, 200)) for u in urls[:40]],
    }


def fetch_epss(now, kev_cves):
    top = fetch_json("https://api.first.org/data/v1/epss?order=!epss&limit=20")
    rows = top.get("data") if isinstance(top, dict) else None
    if not isinstance(rows, list) or not rows:
        raise ValueError("unexpected EPSS shape")
    def norm(r):
        try:
            return {"cve": clean(r.get("cve"), 30),
                    "epss": round(float(r.get("epss")), 5),
                    "percentile": round(float(r.get("percentile")), 5)}
        except (TypeError, ValueError):
            return None
    top20 = [x for x in (norm(r) for r in rows) if x]
    scores = {}
    if kev_cves:
        q = urllib.parse.quote(",".join(kev_cves[:60]))
        data = fetch_json("https://api.first.org/data/v1/epss?cve=" + q)
        for r in (data.get("data") or []) if isinstance(data, dict) else []:
            n = norm(r)
            if n:
                scores[n["cve"]] = n
    return int(top.get("total") or len(top20)), {"top": top20, "kev_scores": scores}


def fetch_hibp(now):
    data = fetch_json("https://haveibeenpwned.com/api/v3/breaches")
    if not isinstance(data, list) or not data:
        raise ValueError("unexpected HIBP shape")
    rows = []
    for r in data:
        if not isinstance(r, dict):
            continue
        added = parse_date(r.get("AddedDate"))
        rows.append({
            "name": clean(r.get("Title") or r.get("Name"), 80),
            "domain": clean(r.get("Domain"), 80),
            "breach_date": clean(r.get("BreachDate"), 12),
            "added_date": added.date().isoformat() if added else "",
            "pwn_count": int(r.get("PwnCount") or 0),
            "data_classes": [clean(c, 40) for c in (r.get("DataClasses") or [])][:8],
            "verified": bool(r.get("IsVerified")),
            "_added": added,
        })
    rows.sort(key=lambda r: r["_added"] or datetime.min.replace(tzinfo=timezone.utc),
              reverse=True)
    recent = [{k: v for k, v in r.items() if not k.startswith("_")}
              for r in rows[:100]]
    return len(data), {"total": len(data),
                       "added_30d": sum(1 for r in rows if r["_added"]
                                        and r["_added"] >= now - timedelta(days=30)),
                       "recent": recent}


def fetch_nvd(now):
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=%s"
           "&pubEndDate=%s&resultsPerPage=50"
           % (fmt(now - timedelta(days=7)), fmt(now)))
    data = fetch_json(url)
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        raise ValueError("unexpected NVD shape")
    rows = []
    for item in vulns:
        cve = (item or {}).get("cve") or {}
        desc = ""
        for d in cve.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = clean(d.get("value"), 220)
                break
        cvss = None
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key) or []
            if arr:
                try:
                    cvss = float(arr[0]["cvssData"]["baseScore"])
                except (KeyError, TypeError, ValueError):
                    cvss = None
                break
        rows.append({"cve": clean(cve.get("id"), 30),
                     "published": clean(cve.get("published"), 12),
                     "cvss": cvss, "summary": desc})
    rows.sort(key=lambda r: (r["cvss"] is None, -(r["cvss"] or 0)))
    return int(data.get("totalResults") or len(rows)), {"recent": rows[:50]}


def fetch_rss(url, source_name, limit=15):
    text = fetch_text(url, cap=5 * 1024 * 1024)
    root = ET.fromstring(text)
    items = []
    for item in root.iter("item"):
        title = clean(item.findtext("title"), 180)
        link = clean(item.findtext("link"), 300)
        pub = item.findtext("pubDate") or ""
        when = None
        try:
            when = parsedate_to_datetime(pub)
        except (TypeError, ValueError):
            when = parse_date(pub)
        if title and link.startswith(("https://", "http://")):
            items.append({"title": title, "link": link,
                          "date": when.date().isoformat() if when else "",
                          "source": source_name})
        if len(items) >= limit:
            break
    if not items:
        raise ValueError("no RSS items parsed")
    return len(items), {"items": items}


def build_intel(now, previous, slices):
    """Fetch the 16 extra feeds; returns (registry_entries, intel)."""
    prev_intel = (previous or {}).get("intel", {})
    prev_reg = {r["id"]: r for r in (previous or {}).get("source_registry", [])}
    kev_cves = [k["cve"] for k in (slices.get("cisa_kev") or {}).get("recent", [])]
    fetchers = {
        "spamhaus_drop4": lambda: fetch_spamhaus("spamhaus_drop4", previous, now),
        "spamhaus_drop6": lambda: fetch_spamhaus("spamhaus_drop6", previous, now),
        "blocklist_de": lambda: fetch_ip_list("blocklist_de"),
        "cins_army": lambda: fetch_ip_list("cins_army"),
        "tor_exits": lambda: fetch_ip_list("tor_exits"),
        "ipsum": lambda: fetch_ip_list("ipsum"),
        "et_compromised": lambda: fetch_ip_list("et_compromised"),
        "binarydefense": lambda: fetch_ip_list("binarydefense"),
        "greensnow": lambda: fetch_ip_list("greensnow"),
        "firehol_level1": lambda: (lambda nets: (len(nets), {"cidrs": sorted(set(nets))}))(
            parse_cidr_lines(fetch_text(FEED_URLS["firehol_level1"]))),
        "phishing_db": lambda: fetch_phishing(now),
        "epss": lambda: fetch_epss(now, kev_cves),
        "hibp_breaches": lambda: fetch_hibp(now),
        "nvd_recent": lambda: fetch_nvd(now),
        "news_bleeping": lambda: fetch_rss("https://www.bleepingcomputer.com/feed/",
                                           "BleepingComputer"),
        "news_thn": lambda: fetch_rss("https://feeds.feedburner.com/TheHackersNews",
                                      "The Hacker News"),
    }
    # Previous per-source raw data for carry-over.
    prev_raw = prev_intel.get("_raw", {})
    registry, raw, any_ok = [], {}, False
    meta = {m[0]: m for m in SOURCE_META}
    for source, fetcher in fetchers.items():
        try:
            count, data = fetcher()
            any_ok = True
            raw[source] = data
            registry.append({"id": source, "ok": True,
                             "fetched_at": data.get("fetched_at") or now.isoformat(),
                             "count": count,
                             **({"cached": True} if data.get("cached") else {})})
        except Exception as exc:  # noqa: BLE001
            carried = prev_raw.get(source)
            if carried is None and source in IP_CODES:
                code = IP_CODES[source]
                ips = [ip for ip, codes in prev_intel.get("ip_index", {}).items()
                       if code in codes]
                carried = {"ips": ips} if ips else None
            if carried is not None:
                raw[source] = carried
            registry.append({"id": source, "ok": False,
                             "fetched_at": now.isoformat(),
                             "count": (prev_reg.get(source) or {}).get("count", 0),
                             "error": clean(exc, 160),
                             "carried_over": carried is not None})
    if not any_ok and not raw:
        return registry, prev_intel, False

    # Aggregate IP index: ip -> source codes, multi-source first, cap 22k.
    ip_codes = defaultdict(set)
    feodo_ips = [i["ip"] for i in (slices.get("feodo_tracker") or {}).get("indicators", [])]
    for ip in feodo_ips:
        ip_codes[ip].add(IP_CODES["feodo_tracker"])
    for source, code in IP_CODES.items():
        if source == "feodo_tracker":
            continue
        for ip in (raw.get(source) or {}).get("ips", []):
            ip_codes[ip].add(code)
    ranked = sorted(ip_codes.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ip_index = {ip: "".join(sorted(codes)) for ip, codes in ranked[:22000]}
    cidr_index, cidr_by_source = [], {}
    for source, code in CIDR_CODES.items():
        nets = (raw.get(source) or {}).get("cidrs", [])
        cidr_by_source[source] = nets
        cidr_index.extend([n, code] for n in nets)
    phish = raw.get("phishing_db") or {}
    epss = raw.get("epss") or {}
    hibp = raw.get("hibp_breaches") or {}
    # CVE watch: KEV recent + EPSS + NVD merged by CVE id.
    cve_watch = {}
    for k in (slices.get("cisa_kev") or {}).get("recent", []):
        cve_watch[k["cve"]] = {"cve": k["cve"], "kev": True,
                               "vendor": k["vendor"], "product": k["product"],
                               "date_added": k["date_added"],
                               "ransomware_use": k["ransomware_use"]}
    for cve, s in (epss.get("kev_scores") or {}).items():
        cve_watch.setdefault(cve, {"cve": cve})["epss"] = s["epss"]
        cve_watch[cve]["percentile"] = s["percentile"]
    for n in (raw.get("nvd_recent") or {}).get("recent", []):
        row = cve_watch.setdefault(n["cve"], {"cve": n["cve"]})
        row.update({"cvss": n["cvss"], "published": n["published"],
                    "summary": n["summary"]})
    for t in epss.get("top", []):
        row = cve_watch.setdefault(t["cve"], {"cve": t["cve"]})
        row.setdefault("epss", t["epss"])
        row.setdefault("percentile", t["percentile"])
    intel = {
        "ip_index": ip_index,
        "ip_index_total": len(ip_codes),
        "ip_codes": {v: k for k, v in IP_CODES.items()},
        "cidr_index": cidr_index,
        "cidr_codes": {v: k for k, v in CIDR_CODES.items()},
        "phishing": phish,
        "cve_watch": sorted(cve_watch.values(),
                            key=lambda r: (not r.get("kev"),
                                           -(r.get("epss") or 0),
                                           -(r.get("cvss") or 0)))[:120],
        "epss_top": epss.get("top", []),
        "breaches": hibp,
        "news": ((raw.get("news_bleeping") or {}).get("items", [])
                 + (raw.get("news_thn") or {}).get("items", [])),
        "tor_count": len((raw.get("tor_exits") or {}).get("ips", [])),
        "_raw": {k: v for k, v in raw.items()
                 if k not in ("blocklist_de", "cins_army", "ipsum",
                              "et_compromised", "binarydefense", "greensnow",
                              "tor_exits")},
    }
    # IP-list carry-over reconstructs from ip_index codes next run.
    return registry, intel, any_ok


if __name__ == "__main__":
    sys.exit(main())
