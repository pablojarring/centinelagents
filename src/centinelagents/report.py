"""Generación del informe en Markdown."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from .models import Finding


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def build_report(
    target: str,
    findings: list[Finding],
    executive_summary: str,
    warnings: list[str],
    top: int,
    model: str | None,
    extra: str = "",
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    by_priority = Counter(f.priority for f in findings)
    kev_count = sum(f.in_kev for f in findings)
    fixable = sum(f.has_fix for f in findings)

    lines = [
        "# Informe de triage de vulnerabilidades",
        "",
        f"- **Objetivo analizado:** `{target}`",
        f"- **Fecha:** {now}",
        f"- **Motor de análisis:** {model or 'determinista (sin LLM)'}",
        "",
        "## Resumen ejecutivo",
        "",
        executive_summary,
        "",
        "## Indicadores",
        "",
        "| Total | P1 | P2 | P3 | P4 | En CISA KEV | Con corrección disponible |",
        "|---|---|---|---|---|---|---|",
        f"| {len(findings)} | {by_priority['P1']} | {by_priority['P2']} | {by_priority['P3']} | {by_priority['P4']} | {kev_count} | {fixable} |",
        "",
        f"## Top {min(top, len(findings))} hallazgos a corregir primero",
        "",
        "| # | Prioridad | Riesgo | CVE | Paquete | Versión | Corrección | KEV | EPSS |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(findings[:top], 1):
        epss = f"{f.epss:.1%}" if f.epss is not None else "—"
        lines.append(
            f"| {i} | {f.priority} | {f.risk_score} | {f.cve} | {_md_escape(f.package)} | "
            f"{_md_escape(f.installed_version)} | {_md_escape(f.fixed_version or 'sin corrección')} | "
            f"{'Sí' if f.in_kev else 'No'} | {epss} |"
        )
    lines += ["", "## Detalle y plan de acción", ""]
    for i, f in enumerate(findings[:top], 1):
        lines += [
            f"### {i}. {f.cve} en `{f.package}` ({f.priority})",
            "",
            f"- **Descripción:** {f.title or 'sin descripción'}",
            f"- **Ubicación:** `{f.target}`",
            f"- **Por qué esta prioridad:** {f.rationale}",
            f"- **Corrección sugerida:** {f.remediation}",
            "",
        ]
    if extra:
        lines += [extra]
    if warnings:
        lines += ["## Advertencias", ""] + [f"- {w}" for w in warnings] + [""]
    lines += [
        "---",
        "Generado por [CentinelAgents](https://github.com/pablojarring/centinelagents). "
        "Las prioridades son una recomendación: valida cada decisión con el contexto de tu organización.",
        "",
    ]
    return "\n".join(lines)
