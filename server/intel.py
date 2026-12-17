"""
Live Threat Intelligence engine for ServerShield:
  - OSV.dev Batch API (Ubuntu / Debian ecosystem CVE & USN/DSA lookups)
  - CISA Known Exploited Vulnerabilities (KEV) JSON catalog
  - FIRST EPSS (Exploit Prediction Scoring System) API prioritization
All network fetches use strict HTTPS without redirects and cache cleanly in SQLite.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss"


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects disabled", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirects)


def _fetch_json(url, payload=None, timeout=6):
    headers = {"User-Agent": "ServerShield-Intel/8.1", "Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with _OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read(4_000_000).decode("utf-8", errors="replace"))


def fetch_cisa_kev(timeout=6):
    """Return a set of CVE IDs listed in CISA KEV."""
    data = _fetch_json(CISA_KEV_URL, timeout=timeout)
    return sorted({
        str(item["cveID"]).strip().upper()
        for item in data.get("vulnerabilities", [])
        if item.get("cveID")
    })


def query_osv_batch(queries, ecosystem, timeout=6):
    """Ask OSV.dev which known vulnerabilities affect these exact distribution package versions.

    queries: [(source package, version, binary package)], using the distribution's SOURCE package names
    ("openssh", "glibc"), which is what OSV indexes; ecosystem: the release, e.g. "Ubuntu:24.04:LTS" or "Debian:12"
    (see mainline.osv_ecosystem). The batch API returns only IDs; Ubuntu's and Debian's per-CVE records are
    UBUNTU-CVE-... and DEBIAN-CVE-..., which we turn back into CVE IDs (their USN/DSA/DLA notices repeat the same
    CVEs and are skipped). Returns {binary package: [hit dicts]}."""
    if not queries or not ecosystem:
        return {}
    queries = list(queries)[:100]
    body = {"queries": [{"package": {"ecosystem": ecosystem, "name": src}, "version": ver} for src, ver, _ in queries]}
    data = _fetch_json(OSV_BATCH_URL, payload=body, timeout=timeout)
    out = {}
    for (src, ver, pkg), entry in zip(queries, data.get("results") or []):
        cves = []
        for v in entry.get("vulns") or []:
            m = re.fullmatch(r"(?:UBUNTU|DEBIAN)-(CVE-\d{4}-\d{4,7})", str(v.get("id") or ""))
            if m and m.group(1) not in cves:
                cves.append(m.group(1))
        if cves:
            out[pkg] = [{
                "cve": cve, "pkg": pkg, "installed": ver, "fixed": f"a newer {ecosystem.split(':')[0]} package",
                "cvss": None, "kev": False, "confidence": "distro", "source": src,
                "title": f"{cve} in {src} (OSV.dev: this exact {ecosystem} package version is affected)",
                "remediation": f"sudo apt update && sudo apt install --only-upgrade {pkg}",
            } for cve in cves[:25]]
    return out


def fetch_epss_scores(cve_ids, timeout=6):
    """Query FIRST EPSS API for CVE exploitation probabilities (0..1) and percentiles."""
    clean = [c for c in sorted(set(cve_ids)) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(c))]
    if not clean:
        return {}
    url = f"{EPSS_API_URL}?cve={urllib.parse.quote(','.join(clean[:60]))}"
    data = _fetch_json(url, timeout=timeout)
    scores = {}
    for row in data.get("data") or []:
        cve = row.get("cve")
        if not cve:
            continue
        try:
            scores[cve] = {
                "epss": round(float(row.get("epss", 0.0)), 4),
                "percentile": round(float(row.get("percentile", 0.0)), 4),
                "date": row.get("date", ""),
            }
        except (TypeError, ValueError):
            continue
    return scores


def priority_tier(cvss, kev, epss_prob):
    """P1: exploited in the wild, or severe and likely to be exploited. Unknown severity counts as P2."""
    if kev or (cvss is not None and cvss >= 7.0 and (epss_prob or 0) >= 0.20):
        return "P1 - Critical"
    if cvss is None or cvss >= 7.0 or (epss_prob or 0) >= 0.10:
        return "P2 - High"
    return "P3 - Standard"


def enrich_advisories(hits, kev_set=None, epss_map=None):
    """Add CISA KEV and FIRST EPSS data (only real, synced data: no made-up scores) and a priority tier."""
    kev_lookup = set(kev_set or ())
    epss_lookup = epss_map or {}
    enriched = []
    for h in hits:
        cve = h["cve"]
        is_kev = bool(h.get("kev") or cve in kev_lookup)
        ep = epss_lookup.get(cve)
        epss_prob = float(ep["epss"]) if ep else None
        enriched.append({
            **h,
            "kev": is_kev,
            "epss": epss_prob,
            "epss_pct": round(epss_prob * 100, 1) if epss_prob is not None else None,
            "percentile": round(float(ep.get("percentile", 0.0)) * 100, 1) if ep else None,
            "tier": priority_tier(h.get("cvss"), is_kev, epss_prob),
        })
    enriched.sort(key=lambda x: (x["tier"], -(x["epss"] or 0), -(x.get("cvss") or 0), x["cve"]))
    return enriched


def load_cache(conn, cache_key, max_age_hours=24):
    row = conn.execute("SELECT fetched_at, payload_json FROM intel_cache WHERE key = ?", (cache_key,)).fetchone()
    if row is None:
        return None
    try:
        ts = datetime.fromisoformat(row[0])
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) - ts > timedelta(hours=max_age_hours):
            return None
        return json.loads(row[1])
    except Exception:  # noqa: BLE001
        return None


def save_cache(conn, cache_key, payload):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    conn.execute("""INSERT INTO intel_cache (key, fetched_at, payload_json) VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET fetched_at = excluded.fetched_at,
                                                   payload_json = excluded.payload_json""",
                 (cache_key, now, json.dumps(payload)))
