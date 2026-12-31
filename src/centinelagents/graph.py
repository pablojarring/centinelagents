"""CentinelAgents agent graph, built with LangGraph.

scan -> enrich -> prioritize (agent) -> remediate -> [patch (agent)] -> write_report (agent)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph
from typing_extensions import TypedDict

from . import deps, feed
from .enrich import enrich
from .fixer import FixError, apply_plan, open_pull_request, plan_fixes, pr_body
from .llm import get_llm, structured, text_of
from .models import AgentReviewBatch, Finding
from .remediation import remediate_all
from .report import build_report, count
from .scanner import ScannerError, load_trivy_json, parse_trivy, run_trivy
from .scoring import score_all

VALID_PRIORITIES = {"P1", "P2", "P3", "P4"}

PRIORITIZER_PROMPT = """You are a senior vulnerability management analyst.
You receive findings already sorted by a deterministic risk score (CVSS, CISA KEV, EPSS, fix available).
For each finding, confirm or adjust its priority (P1 = fix immediately, P4 = can wait) and explain why
in one or two sentences, without unnecessary jargon. Rules:
- A CVE in CISA KEV never goes below P1.
- Do not invent data that is not in the input.
- Consider the package type and the location (for example, a development dependency weighs less)."""

SUMMARY_PROMPT = """You are responsible for cybersecurity and you write for the management of a company in Ecuador.
With the data you receive, write an executive summary of 3 to 5 sentences: overall state of the risk,
what to fix first and why. Use only the data provided, without inventing figures."""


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
    elif state.get("image") or not Path(state["target"]).is_dir():
        report = run_trivy(state["target"], image=state.get("image", False))
    else:
        packages, gaps = deps.read(state["target"])
        check = feed.check(packages, offline=state.get("offline", False))
        try:
            others = parse_trivy(run_trivy(state["target"])) if shutil.which("trivy") else []
        except (ScannerError, ValueError, subprocess.TimeoutExpired) as exc:
            others, gaps = [], [*gaps, f"Trivy failed: {exc}"]
        return {"findings": feed.join(check.findings, others), "warnings": gaps + check.gaps}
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
            reviewer = structured(llm, AgentReviewBatch)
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
            warnings.append(f"The prioritization agent failed; the deterministic prioritization was used ({exc}).")
    return {"findings": findings, "warnings": warnings, "model": os.getenv("CENTINEL_MODEL") or None}


def remediate_node(state: State) -> State:
    return {"findings": remediate_all(state["findings"])}


PR_PROMPT = """You are a security engineer. Write, in 2 or 3 sentences, why this pull request
should be reviewed and merged soon. Use only the data provided."""


def patch_node(state: State) -> State:
    findings = state["findings"]
    warnings = list(state.get("warnings", []))
    if state.get("image") or not Path(state["target"]).is_dir():
        warnings.append("Automatic fixing only works on a local repository; it was skipped.")
        return {"warnings": warnings, "fix_result": {}}
    plan = plan_fixes(findings, state["target"])
    result: dict = {"fixes": [f.__dict__ for f in plan.fixes], "skipped": plan.skipped, "branch": None, "pr_url": None}
    if not plan.fixes:
        warnings.append("There were no applicable automatic fixes.")
        return {"warnings": warnings, "fix_result": result}
    try:
        branch = apply_plan(plan, state["target"])
        result["branch"] = branch
        if state.get("open_pr"):
            cves = sorted({c for fx in plan.fixes for c in fx.cves})
            summary = (
                f"This PR updates {count(len(plan.fixes), 'dependency', 'dependencies')} to fix {count(len(cves), 'vulnerability', 'vulnerabilities')} "
                "prioritized by real risk (CVSS, CISA KEV and EPSS)."
            )
            llm = get_llm()
            if llm is not None:
                try:
                    data = [{"package": fx.package, "from": fx.old, "to": fx.new, "cves": fx.cves} for fx in plan.fixes]
                    msg = llm.invoke([("system", PR_PROMPT), ("human", json.dumps(data, ensure_ascii=False))])
                    summary = text_of(msg) or summary
                except Exception as exc:
                    warnings.append(f"The agent could not write the PR; the default text was used ({exc}).")
            title = f"fix(deps): fix {count(len(cves), 'vulnerability', 'vulnerabilities')} ({', '.join(cves[:3])}{'…' if len(cves) > 3 else ''})"
            result["pr_url"] = open_pull_request(state["target"], branch, title, pr_body(plan, findings, summary))
    except FixError as exc:
        warnings.append(f"The automatic fix could not be applied: {exc}")
    return {"warnings": warnings, "fix_result": result}


def _fixes_section(result: dict) -> str:
    if not result:
        return ""
    lines = ["## Fixes applied by the agent", ""]
    for fx in result.get("fixes", []):
        lines.append(f"- `{fx['package']}` in `{fx['file']}`: {fx['old']} → {fx['new']} ({', '.join(fx['cves'])})")
    if result.get("branch"):
        lines.append(f"- Branch: `{result['branch']}`")
    if result.get("pr_url"):
        lines.append(f"- Pull request: {result['pr_url']}")
    if result.get("skipped"):
        lines += ["", "**Need manual review:**", ""] + [f"- {s}" for s in result["skipped"]]
    return "\n".join(lines) + "\n"


def _default_summary(findings: list[Finding]) -> str:
    if not findings:
        return "No known vulnerabilities were found in the analyzed target."
    p1 = [f for f in findings if f.priority == "P1"]
    kev = [f for f in findings if f.in_kev]
    fixable = sum(f.has_fix for f in findings)
    text = f"The scan found {count(len(findings), 'vulnerability', 'vulnerabilities')}. Needing immediate attention (P1): {len(p1)}."
    if kev:
        text += f" In the CISA KEV catalog, meaning actively exploited in the real world: {len(kev)}."
    text += f" With a fixed version available, so resolvable by updating dependencies: {fixable}."
    if p1:
        text += f" The first one to fix is {p1[0].cve} in {p1[0].package}."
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
            summary = text_of(msg) or summary
        except Exception as exc:
            warnings.append(f"The report agent failed; the deterministic summary was used ({exc}).")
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
        .add_node("scan", scan_node)
        .add_node("enrich", enrich_node)
        .add_node("prioritize", prioritize_node)
        .add_node("remediate", remediate_node)
        .add_node("write_report", report_node)
        .add_edge(START, "scan")
        .add_edge("scan", "enrich")
        .add_edge("enrich", "prioritize")
        .add_edge("prioritize", "remediate")
        .add_node("patch", patch_node)
        .add_conditional_edges("remediate", lambda s: "patch" if s.get("fix") else "write_report", ["patch", "write_report"])
        .add_edge("patch", "write_report")
        .add_edge("write_report", END)
        .compile()
    )
