"""Grafo de agentes de CentinelAgents, construido con LangGraph.

escanear -> enriquecer -> priorizar (agente) -> remediar -> [parchear (agente)] -> reportar (agente)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from .enrich import enrich
from .fixer import FixError, apply_plan, open_pull_request, plan_fixes, pr_body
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
    fix: bool
    open_pr: bool
    fix_result: dict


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


PR_PROMPT = """Eres un ingeniero de seguridad. Escribe en español, en 2 o 3 oraciones, por qué este pull request
debe revisarse y fusionarse pronto. Usa solo los datos entregados."""


def patch_node(state: State) -> State:
    findings = state["findings"]
    warnings = list(state.get("warnings", []))
    if state.get("image") or not Path(state["target"]).is_dir():
        warnings.append("La corrección automática solo funciona sobre un repositorio local; se omitió.")
        return {"warnings": warnings, "fix_result": {}}
    plan = plan_fixes(findings, state["target"])
    result: dict = {"fixes": [f.__dict__ for f in plan.fixes], "skipped": plan.skipped, "branch": None, "pr_url": None}
    if not plan.fixes:
        warnings.append("No hubo correcciones automáticas aplicables.")
        return {"warnings": warnings, "fix_result": result}
    try:
        branch = apply_plan(plan, state["target"])
        result["branch"] = branch
        if state.get("open_pr"):
            cves = sorted({c for fx in plan.fixes for c in fx.cves})
            summary = (
                f"Este PR actualiza {len(plan.fixes)} dependencias para corregir {len(cves)} vulnerabilidades "
                "priorizadas por riesgo real (CVSS, CISA KEV y EPSS)."
            )
            llm = get_llm()
            if llm is not None:
                try:
                    data = [{"package": fx.package, "from": fx.old, "to": fx.new, "cves": fx.cves} for fx in plan.fixes]
                    msg = llm.invoke([("system", PR_PROMPT), ("human", json.dumps(data, ensure_ascii=False))])
                    if isinstance(msg.content, str) and msg.content.strip():
                        summary = msg.content.strip()
                except Exception as exc:
                    warnings.append(f"El agente no pudo redactar el PR; se usó el texto por defecto ({exc}).")
            title = f"fix(deps): corrige {len(cves)} vulnerabilidades ({', '.join(cves[:3])}{'…' if len(cves) > 3 else ''})"
            result["pr_url"] = open_pull_request(state["target"], branch, title, pr_body(plan, findings, summary))
    except FixError as exc:
        warnings.append(f"No se pudo aplicar la corrección automática: {exc}")
    return {"warnings": warnings, "fix_result": result}


def _fixes_section(result: dict) -> str:
    if not result:
        return ""
    lines = ["## Correcciones aplicadas por el agente", ""]
    for fx in result.get("fixes", []):
        lines.append(f"- `{fx['package']}` en `{fx['file']}`: {fx['old']} → {fx['new']} ({', '.join(fx['cves'])})")
    if result.get("branch"):
        lines.append(f"- Rama: `{result['branch']}`")
    if result.get("pr_url"):
        lines.append(f"- Pull request: {result['pr_url']}")
    if result.get("skipped"):
        lines += ["", "**Requieren revisión manual:**", ""] + [f"- {s}" for s in result["skipped"]]
    return "\n".join(lines) + "\n"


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
        extra=_fixes_section(state.get("fix_result") or {}),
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
        .add_node("parchear", patch_node)
        .add_conditional_edges("remediar", lambda s: "parchear" if s.get("fix") else "reportar", ["parchear", "reportar"])
        .add_edge("parchear", "reportar")
        .add_edge("reportar", END)
        .compile()
    )
