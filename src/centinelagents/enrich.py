"""Enriquecimiento de hallazgos con inteligencia de amenazas pública.

- CISA KEV: catálogo de vulnerabilidades explotadas activamente.
- FIRST EPSS: probabilidad de que una vulnerabilidad sea explotada en los próximos 30 días.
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
    """Descarga el catálogo KEV (con caché de 24 h) y lo indexa por CVE."""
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
    """Consulta EPSS por lotes y devuelve {cve: {"epss": float, "percentile": float}}."""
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
    """Enriquece los hallazgos. Devuelve también advertencias si alguna fuente no respondió."""
    warnings: list[str] = []
    if offline:
        return findings, ["Modo offline: sin datos de KEV ni EPSS."]
    kev: dict[str, dict] = {}
    epss: dict[str, dict] = {}
    try:
        kev = fetch_kev()
    except Exception as exc:  # la red puede fallar; el análisis sigue con menos contexto
        warnings.append(f"No se pudo obtener CISA KEV: {exc}")
    try:
        epss = fetch_epss([f.cve for f in findings])
    except Exception as exc:
        warnings.append(f"No se pudo obtener EPSS: {exc}")
    return apply_enrichment(findings, kev, epss), warnings
