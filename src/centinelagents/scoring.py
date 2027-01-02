"""Deterministic risk score: the base the agent reasons on.

The score (0-100) combines:
- Technical severity (CVSS or, if missing, the declared severity).
- Real exploitation: being in CISA KEV weighs more than any CVSS.
- Probability of exploitation (EPSS).
- Whether a fixed version exists (fixing is cheap, better to do it now).
"""

from __future__ import annotations

from .models import SEVERITY_ORDER, Finding

_SEVERITY_FALLBACK = {4: 9.0, 3: 7.5, 2: 5.0, 1: 2.5, 0: 0.0}


def risk_score(f: Finding) -> float:
    cvss = f.cvss if f.cvss is not None else _SEVERITY_FALLBACK[SEVERITY_ORDER.get(f.severity, 0)]
    score = cvss * 5.0  # up to 50 points for technical severity
    if f.in_kev:
        score += 30
        if f.kev_ransomware:
            score += 5
    if f.epss is not None:
        score += 10 * f.epss  # up to 10 points for probability of exploitation
    if f.has_fix:
        score += 5
    return round(min(score, 100.0), 1)


def priority_for(score: float, f: Finding) -> str:
    if f.in_kev or f.malicious or score >= 55:
        return "P1"
    if score >= 40:
        return "P2"
    if score >= 25:
        return "P3"
    return "P4"


def default_rationale(f: Finding) -> str:
    parts = []
    if f.malicious:
        parts.append("the package itself was published to attack whoever installs it")
    if f.in_kev:
        parts.append("it is in the CISA KEV catalog (actively exploited)")
        if f.kev_ransomware:
            parts.append("it has been used in ransomware campaigns")
    if f.epss is not None:
        parts.append(f"EPSS exploitation probability of {f.epss:.1%}")
    if f.cvss is not None:
        parts.append(f"CVSS {f.cvss}")
    else:
        parts.append(f"{f.severity} severity")
    if not f.malicious:
        parts.append("a fixed version is available" if f.has_fix else "there is no fixed version yet")
    return "Priority assigned because: " + ", ".join(parts) + "."


def score_all(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        f.risk_score = risk_score(f)
        f.priority = priority_for(f.risk_score, f)
        f.rationale = default_rationale(f)
    return sorted(findings, key=lambda x: x.risk_score, reverse=True)
