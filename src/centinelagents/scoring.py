"""Puntaje de riesgo determinista: la base sobre la que razona el agente.

El puntaje (0-100) combina:
- Severidad técnica (CVSS o, si no hay, la severidad declarada).
- Explotación real: estar en CISA KEV pesa más que cualquier CVSS.
- Probabilidad de explotación (EPSS).
- Si existe una versión corregida (corregir es barato, conviene hacerlo ya).
"""

from __future__ import annotations

from .models import SEVERITY_ORDER, Finding

_SEVERITY_FALLBACK = {4: 9.0, 3: 7.5, 2: 5.0, 1: 2.5, 0: 0.0}


def risk_score(f: Finding) -> float:
    cvss = f.cvss if f.cvss is not None else _SEVERITY_FALLBACK[SEVERITY_ORDER.get(f.severity, 0)]
    score = cvss * 5.0  # hasta 50 puntos por severidad técnica
    if f.in_kev:
        score += 30
        if f.kev_ransomware:
            score += 5
    if f.epss is not None:
        score += 10 * f.epss  # hasta 10 puntos por probabilidad de explotación
    if f.has_fix:
        score += 5
    return round(min(score, 100.0), 1)


def priority_for(score: float, f: Finding) -> str:
    if f.in_kev or score >= 55:
        return "P1"
    if score >= 40:
        return "P2"
    if score >= 25:
        return "P3"
    return "P4"


def default_rationale(f: Finding) -> str:
    parts = []
    if f.in_kev:
        parts.append("está en el catálogo CISA KEV (se explota activamente)")
        if f.kev_ransomware:
            parts.append("se ha usado en campañas de ransomware")
    if f.epss is not None:
        parts.append(f"probabilidad de explotación EPSS de {f.epss:.1%}")
    if f.cvss is not None:
        parts.append(f"CVSS {f.cvss}")
    else:
        parts.append(f"severidad {f.severity}")
    parts.append("tiene versión corregida disponible" if f.has_fix else "aún no tiene versión corregida")
    return "Prioridad asignada porque " + ", ".join(parts) + "."


def score_all(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        f.risk_score = risk_score(f)
        f.priority = priority_for(f.risk_score, f)
        f.rationale = default_rationale(f)
    return sorted(findings, key=lambda x: x.risk_score, reverse=True)
