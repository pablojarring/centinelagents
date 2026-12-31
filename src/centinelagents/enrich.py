"""Enrichment of findings with public threat intelligence.

- CISA KEV: catalog of actively exploited vulnerabilities.
- FIRST EPSS: probability that a vulnerability will be exploited in the next 30 days.
"""

from __future__ import annotations

import httpx

from . import feed
from .models import Finding

EPSS_URL = "https://api.first.org/data/v1/epss"


def fetch_epss(cves: list[str], client: httpx.Client | None = None, batch: int = 100) -> dict[str, dict]:
    """Queries EPSS in batches and returns {cve: {"epss": float, "percentile": float}}."""
    client = client or feed._client()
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
        entry = next((kev[i] for i in (f.cve, *f.aliases) if i in kev), None)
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
    if not findings:
        return findings, []
    warnings: list[str] = []
    kev, status = feed.exploited(offline=offline)
    if status.problem:
        warnings.append(f"CISA KEV: {status.problem}" + (f"; the copy from {status.updated} was used." if kev else ", so it is not known which ones are being exploited."))
    epss: dict[str, dict] = {}
    if offline:
        warnings.append("Offline mode: no EPSS data, and the vulnerability lists are the last ones downloaded.")
    else:
        try:
            epss = fetch_epss([f.cve for f in findings])
        except Exception as exc:  # the network can fail; the analysis continues with less context
            warnings.append(f"Could not fetch EPSS: {exc}")
    return apply_enrichment(findings, kev, epss), warnings
