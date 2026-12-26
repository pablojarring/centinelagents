"""Enrichment of findings with public threat intelligence.

- CISA KEV: catalog of actively exploited vulnerabilities.
- FIRST EPSS: probability that a vulnerability will be exploited in the next 30 days.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

from .models import Finding

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CACHE_DIR = Path.home() / ".cache" / "centinelagents"
KEV_TTL_SECONDS = 24 * 3600


def fetch_kev(client: httpx.Client | None = None, cache_dir: Path = CACHE_DIR) -> dict[str, dict]:
    """Downloads the KEV catalog (with a 24 h cache) and indexes it by CVE."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache = cache_dir / "kev.json"
    if cache.exists() and time.time() - cache.stat().st_mtime < KEV_TTL_SECONDS:
        data = json.loads(cache.read_text(encoding="utf-8"))
    else:
        client = client or httpx.Client(timeout=30)
        resp = client.get(KEV_URL)
        resp.raise_for_status()
        data = resp.json()
        cache.write_text(json.dumps(data), encoding="utf-8")
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def fetch_epss(cves: list[str], client: httpx.Client | None = None, batch: int = 100) -> dict[str, dict]:
    """Queries EPSS in batches and returns {cve: {"epss": float, "percentile": float}}."""
    client = client or httpx.Client(timeout=30)
    out: dict[str, dict] = {}
    unique = sorted({c for c in cves if c.startswith("CVE-")})
    for i in range(0, len(unique), batch):
        chunk = unique[i : i + batch]
        resp = client.get(EPSS_URL, params={"cve": ",".join(chunk)})
        resp.raise_for_status()
        for row in resp.json().get("data", []):
            out[row["cve"]] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
    return out


def apply_enrichment(findings: list[Finding], kev: dict[str, dict], epss: dict[str, dict]) -> list[Finding]:
    for f in findings:
        entry = kev.get(f.cve)
        if entry:
            f.in_kev = True
            f.kev_ransomware = entry.get("knownRansomwareCampaignUse", "").lower() == "known"
        score = epss.get(f.cve)
        if score:
            f.epss = score["epss"]
            f.epss_percentile = score["percentile"]
    return findings


def enrich(findings: list[Finding], offline: bool = False) -> tuple[list[Finding], list[str]]:
    """Enriches the findings. Also returns warnings if any source did not respond."""
    warnings: list[str] = []
    if offline:
        return findings, ["Offline mode: no KEV or EPSS data."]
    kev: dict[str, dict] = {}
    epss: dict[str, dict] = {}
    try:
        kev = fetch_kev()
    except Exception as exc:  # the network can fail; the analysis continues with less context
        warnings.append(f"Could not fetch CISA KEV: {exc}")
    try:
        epss = fetch_epss([f.cve for f in findings])
    except Exception as exc:
        warnings.append(f"Could not fetch EPSS: {exc}")
    return apply_enrichment(findings, kev, epss), warnings
