"""Audit report in Markdown."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from ..models import Finding
from ..report import _md_escape, count
from .catalog import ALGORITHMS, DEPRECATED_AFTER, DISALLOWED_AFTER
from .models import CodeFinding, Edit, Rejected
from .quantum import Mosca, Wave, readiness

_STATUS = {"shor": "Vulnerable to a quantum computer", "weak": "Weak today", "resistant": "Resistant"}


def _code(text: str) -> str:
    """Inline fragment that cannot break the table or the Markdown."""
    return "`" + text.replace("`", "'").replace("|", "¦").replace("\n", " ") + "`"


def _fence(text: str, lang: str = "") -> list[str]:
    mark = "```"
    while mark in text:
        mark += "`"
    return [mark + lang, text, mark]


def _more(total: int, shown: int) -> list[str]:
    return [f"- … and {total - shown} more in `findings.json`."] if total > shown else []


def default_summary(findings: list[CodeFinding], assets: list[CodeFinding], cves: list[Finding], mosca: Mosca) -> str:
    live = [f for f in findings if not f.in_test]
    if not live and not cves:
        return "The rules found no problems in the analyzed code."
    p1 = [f for f in live if f.priority == "P1"]
    hndl = [f for f in live if f.hndl]
    good, total = readiness(assets)
    text = f"The audit found {count(len(live), 'problem')} in the code. Needing immediate attention (P1): {len(p1)}."
    if hndl:
        text += (f" In {count(len(hndl), 'place')}, data is encrypted or keys are agreed with cryptography that a quantum computer "
                 "will be able to break, so information captured today could be read in the future.")
    if total:
        text += f" Uses of public-key cryptography that are already resistant: {good} of {total}."
    if cves:
        text += f" The dependencies add {count(len(cves), 'known vulnerability', 'known vulnerabilities')}."
    if p1:
        text += f" Fix first: {p1[0].title} in `{p1[0].file}:{p1[0].line}`."
    return text


def build_audit_report(*, target: str, findings: list[CodeFinding], assets: list[CodeFinding], cves: list[Finding],
                       plan: list[Wave], edits: list[Edit], rejected: list[Rejected], gaps: list[str], warnings: list[str],
                       summary: str, mosca: Mosca, model: str | None, n_files: int, calls: int, top: int,
                       branch: str | None, pr_url: str | None, tests: str | None) -> str:
    live = [f for f in findings if not f.in_test]
    tests_findings = [f for f in findings if f.in_test]
    by_priority = Counter(f.priority for f in live)
    good, total = readiness(assets)
    engine = f" + {model} ({count(calls, 'call')})" if model else " (no LLM)"
    out = [
        "# Security and post-quantum readiness audit", "",
        f"- **Target:** `{target}`",
        f"- **Date:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}",
        f"- **Engine:** deterministic rules{engine}",
        f"- **Files analyzed:** {n_files}", "",
        "## Executive summary", "", summary, "",
        "## Indicators", "",
        "| P1 | P2 | P3 | P4 | Retroactive risk | Resistant public key | Dependency CVEs | Changes ready |",
        "|---|---|---|---|---|---|---|---|",
        f"| {by_priority['P1']} | {by_priority['P2']} | {by_priority['P3']} | {by_priority['P4']} | {sum(f.hndl for f in live)} | "
        f"{f'{good} of {total}' if total else '—'} | {len(cves)} | {len(edits)} |", "",
    ]
    if tests_findings:
        out += [f"Not counted: {count(len(tests_findings), 'finding')} in tests, examples or documentation.", ""]

    if any(f.quantum for f in live):
        out += ["## Is there time to migrate?", "", mosca.explain(), "",
                f"NIST (IR 8547) deprecates RSA, Diffie-Hellman and elliptic curves after {DEPRECATED_AFTER} and "
                f"disallows them after {DISALLOWED_AFTER}. These are deadlines for US federal systems that the rest of the "
                "industry uses as a reference.", ""]
    if plan:
        out += ["## Work plan", ""]
        for i, w in enumerate(plan, 1):
            out += [f"### {i}. {w.name}", "", w.goal, "", f"- **Suggested deadline:** {w.deadline}", f"- **Done when:** {w.done_when}"]
            if w.findings:
                places = Counter(f.file for f in w.findings)
                shown = places.most_common(8)
                out.append("- **Where:** " + ", ".join(f"`{p}`" + (f" ({n})" if n > 1 else "") for p, n in shown)
                           + (f" and {count(len(places) - len(shown), 'more file')}" if len(places) > len(shown) else ""))
            out += [f"- {r}" for r in w.recipes] + [""]

    if live:
        out += [f"## Main findings ({min(top, len(live))} of {len(live)})", "",
                "| # | Priority | Finding | Location | Review |", "|---|---|---|---|---|"]
        out += [f"| {i} | {f.priority} | {_md_escape(f.title)} | `{f.file}:{f.line}` | {f.verdict.replace('_', ' ')} |"
                for i, f in enumerate(live[:top], 1)] + [""]
        for i, f in enumerate(live[:top], 1):
            out += [f"### {i}. {f.title} ({f.priority})", "", f"`{f.file}:{f.line}` · {f.cwe or f.rule} · `{f.id}`", "",
                    *_fence(f.snippet, ""), "", f.explanation, "", f"- **Fix:** {f.remediation}",
                    f"- **Why this priority:** {f.rationale}"]
            if f.verdict_reason:
                out.append(f"- **Skeptic:** {f.verdict_reason}")
            out.append("")

    if edits:
        out += ["## Suggested changes", "",
                "Each change was checked by analyzing the file again: the finding disappears and no others appear. "
                "That does not guarantee that the application still works; review each one and run your tests.", ""]
        if branch:
            out += [f"- **Branch:** `{branch}`", f"- **Tests:** {tests}"] + ([f"- **Pull request:** {pr_url}"] if pr_url else []) + [""]
        else:
            out += ["To apply them: `git apply changes.patch`, or repeat the analysis with `--fix`.", ""]
        out += ["| File | Change | Risk | Author |", "|---|---|---|---|"]
        out += [f"| `{e.file}{f':{e.line}' if e.line else ''}` | {_md_escape(e.explanation)} | {e.risk.replace('_', ' ')} | {e.author} |" for e in edits] + [""]

    if cves:
        out += ["## Dependency vulnerabilities", "", "| Priority | CVE | Package | Fix | In CISA KEV |", "|---|---|---|---|---|"]
        out += [f"| {c.priority} | {c.cve} | {_code(c.package)} | {_md_escape(c.fixed_version or 'no fix')} | {'Yes' if c.in_kev else 'No'} |" for c in cves[:top]]
        out += ["", "Details and automatic fix: `centinel scan`.", ""]

    used = [f for f in assets if f.crypto and not f.in_test]
    if used:
        groups: dict[str, list[CodeFinding]] = {}
        for f in used:
            groups.setdefault(f.crypto.algorithm, []).append(f)
        out += ["## Cryptographic inventory", "", "| Algorithm | Status | Uses | Files |", "|---|---|---|---|"]
        order = {"shor": 0, "weak": 1, "resistant": 2}
        for name, items in sorted(groups.items(), key=lambda kv: (order[ALGORITHMS[kv[0]].status], kv[0])):
            out.append(f"| {name} | {_STATUS[ALGORITHMS[name].status]} | {len(items)} | {len({f.file for f in items})} |")
        out += ["", "The details by location are in `cbom.json` (CycloneDX 1.6).", ""]

    out += ["## Coverage and discards", ""]
    if not model:
        out.append("- Without an LLM only the rules apply: logic and authorization flaws are not searched for, and data is not followed across functions.")
    out += [f"- {g}" for g in gaps]
    if rejected:
        out += ["", f"<details><summary>{count(len(rejected), 'item')} discarded or skipped</summary>", ""]
        out += [f"- {_md_escape(r.what)} in `{r.where}`: {_md_escape(r.reason)}" for r in rejected[:100]] + _more(len(rejected), 100) + ["", "</details>"]
    out.append("")
    if warnings:
        out += ["## Warnings", ""] + [f"- {w}" for w in warnings] + [""]
    out += ["---", "Generated by [CentinelAgents](https://github.com/pablojarring/centinelagents). The absence of a problem does not "
            "prove that it does not exist: this audit complements, and does not replace, an expert review.", ""]
    return "\n".join(out)


def audit_pr_body(edits: list[Edit], findings: list[CodeFinding], tests: str) -> str:
    by_id = {f.id: f for f in findings}
    lines = ["## Security fixes and post-quantum readiness", "", "| Priority | Finding | Location | Change | Risk |", "|---|---|---|---|---|"]
    for e in edits:
        f = by_id[e.finding_id]
        lines.append(f"| {f.priority} | {_md_escape(f.title)} | `{e.file}:{f.line}` | {_md_escape(e.explanation)} | {e.risk.replace('_', ' ')} |")
    lines += ["", f"**Tests:** {tests}", "", "### Before merging", "", "- [ ] The tests pass",
              "- [ ] The deployed versions meet the requirements stated in each change"]
    if any(e.risk == "data_migration" for e in edits):
        lines.append("- [ ] There is a plan for the data encrypted in the previous format")
    lines += ["", "_Generated by [CentinelAgents](https://github.com/pablojarring/centinelagents)._"]
    return "\n".join(lines)
