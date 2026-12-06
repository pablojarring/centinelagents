"""Grafo de agentes de CentinelAgents, construido con LangGraph.

escanear -> enriquecer -> priorizar (agente) -> remediar -> reportar (agente)
"""

from __future__ import annotations

import json
import os
from typing import Any

from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from .enrich import enrich
from .llm import get_llm
from .models import AgentReviewBatch, Finding
from .remediation import remediate_all
from .report import build_report
from .scanner import load_trivy_json, parse_trivy, run_trivy
from .scoring import score_all

VALID_PRIORITIES = {"P1", "P2", "P3", "P4"}

PRIORITIZER_PROMPT = """Eres un analista senior de gestión de vulnerabilidades.
Recibes hallazgos ya ordenados por un puntaje de riesgo determinista (CVSS, CISA KEV, EPSS, corrección disponible).
Para cada hallazgo, confirma o ajusta su prioridad (P1 = corregir de inmediato, P4 = puede esperar) y explica
en una o dos oraciones en español, sin jerga innecesaria, por qué. Reglas:
- Un CVE en CISA KEV nunca baja de P1.
- No inventes datos que no estén en la entrada.
- Considera el tipo de paquete y la ubicación (por ejemplo, una dependencia de desarrollo pesa menos)."""

SUMMARY_PROMPT = """Eres el responsable de ciberseguridad y escribes para la gerencia de una empresa en Ecuador.
Con los datos que recibes, redacta un resumen ejecutivo en español de 3 a 5 oraciones: estado general del riesgo,
qué corregir primero y por qué. Usa solo los datos entregados, sin inventar cifras."""


class State(TypedDict, total=False):
    target: str
    image: bool
    from_json: str | None
    offline: bool
    top: int
    findings: list[Finding]
    warnings: list[str]
    executive_summary: str
    report: str
    model: str | None


def _brief(f: Finding) -> dict[str, Any]:
    return {
        "cve": f.cve,
        "package": f.package,
        "installed": f.installed_version,
        "fixed": f.fixed_version,
        "type": f.pkg_type,
        "target": f.target,
        "severity": f.severity,
        "cvss": f.cvss,
        "in_kev": f.in_kev,
        "ransomware": f.kev_ransomware,
        "epss": f.epss,
        "risk_score": f.risk_score,
        "priority": f.priority,
    }


def scan_node(state: State) -> State:
    if state.get("from_json"):
        report = load_trivy_json(state["from_json"])
    else:
        report = run_trivy(state["target"], image=state.get("image", False))
    return {"findings": parse_trivy(report), "warnings": []}


def enrich_node(state: State) -> State:
    findings, warnings = enrich(state["findings"], offline=state.get("offline", False))
    return {"findings": findings, "warnings": state.get("warnings", []) + warnings}


def prioritize_node(state: State) -> State:
    findings = score_all(state["findings"])
    llm = get_llm()
    warnings = list(state.get("warnings", []))
    top = findings[: state.get("top", 10)]
    if llm is not None and top:
        try:
            reviewer = llm.with_structured_output(AgentReviewBatch)
            result: AgentReviewBatch = reviewer.invoke(
                [
                    ("system", PRIORITIZER_PROMPT),
                    ("human", json.dumps([_brief(f) for f in top], ensure_ascii=False)),
                ]
            )
            by_cve = {r.cve: r for r in result.reviews}
            for f in top:
                review = by_cve.get(f.cve)
                if not review or review.priority not in VALID_PRIORITIES:
                    continue
                f.priority = "P1" if f.in_kev else review.priority
                f.rationale = review.rationale
        except Exception as exc:
            warnings.append(f"El agente de priorización falló; se usó la priorización determinista ({exc}).")
    return {"findings": findings, "warnings": warnings, "model": os.getenv("CENTINEL_MODEL") or None}


def remediate_node(state: State) -> State:
    return {"findings": remediate_all(state["findings"])}


def _default_summary(findings: list[Finding]) -> str:
    if not findings:
        return "No se encontraron vulnerabilidades conocidas en el objetivo analizado."
    p1 = [f for f in findings if f.priority == "P1"]
    kev = [f for f in findings if f.in_kev]
    fixable = sum(f.has_fix for f in findings)
    text = f"Se encontraron {len(findings)} vulnerabilidades; {len(p1)} requieren atención inmediata (P1)."
    if kev:
        text += f" {len(kev)} están en el catálogo CISA KEV, es decir, se explotan activamente en el mundo real."
    text += f" {fixable} tienen una versión corregida disponible, por lo que pueden resolverse actualizando dependencias."
    if p1:
        text += f" Lo primero a corregir es {p1[0].cve} en {p1[0].package}."
    return text


def report_node(state: State) -> State:
    findings = state["findings"]
    summary = _default_summary(findings)
    warnings = list(state.get("warnings", []))
    llm = get_llm()
    if llm is not None and findings:
        try:
            data = {
                "total": len(findings),
                "top": [_brief(f) for f in findings[: state.get("top", 10)]],
                "kev": sum(f.in_kev for f in findings),
                "fixable": sum(f.has_fix for f in findings),
            }
            msg = llm.invoke([("system", SUMMARY_PROMPT), ("human", json.dumps(data, ensure_ascii=False))])
            content = msg.content if isinstance(msg.content, str) else str(msg.content)
            if content.strip():
                summary = content.strip()
        except Exception as exc:
            warnings.append(f"El agente de reporte falló; se usó el resumen determinista ({exc}).")
    report = build_report(
        target=state.get("target", ""),
        findings=findings,
        executive_summary=summary,
        warnings=warnings,
        top=state.get("top", 10),
        model=state.get("model"),
    )
    return {"executive_summary": summary, "warnings": warnings, "report": report}


def build_graph():
    return (
        StateGraph(State)
        .add_node("escanear", scan_node)
        .add_node("enriquecer", enrich_node)
        .add_node("priorizar", prioritize_node)
        .add_node("remediar", remediate_node)
        .add_node("reportar", report_node)
        .add_edge(START, "escanear")
        .add_edge("escanear", "enriquecer")
        .add_edge("enriquecer", "priorizar")
        .add_edge("priorizar", "remediar")
        .add_edge("remediar", "reportar")
        .add_edge("reportar", END)
        .compile()
    )
