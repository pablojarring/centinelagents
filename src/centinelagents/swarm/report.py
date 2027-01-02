"""Audit report in Markdown."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from ..feed import Check
from ..models import Finding
from ..usage import describe, imported
from ..report import _md_escape, count
from . import network
from .catalog import ALGORITHMS, DEPRECATED_AFTER, DISALLOWED_AFTER
from .controls import BY_ID, ControlResult
from .models import CodeFinding, Edit, Rejected
from .planner import Profile, TeamPlan
from .quantum import Mosca, Wave, readiness
from .systems import Snapshot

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
        return "The rules found no problems in what was analyzed."
    p1 = [f for f in live if f.priority == "P1"]
    hndl = [f for f in live if f.hndl]
    good, total = readiness(assets)
    text = f"The audit found {count(len(live), 'problem')}. Needing immediate attention (P1): {len(p1)}."
    if hndl:
        text += (f" In {count(len(hndl), 'place')}, data is encrypted or keys are agreed with cryptography that a quantum computer "
                 "will be able to break, so information captured today could be read in the future.")
    if total:
        text += f" Uses of public-key cryptography that are already resistant: {good} of {total}."
    if cves:
        text += f" The dependencies add {count(len(cves), 'known vulnerability', 'known vulnerabilities')}."
        if bad := sorted({c.package for c in cves if c.malicious}):
            text += f" Remove now, because they are malicious packages: {', '.join(bad)}."
        if used := sum(c.in_kev for c in cves):
            text += f" Attackers are already exploiting {used} of them."
    if p1:
        text += f" Fix first: {p1[0].title} in `{p1[0].file}:{p1[0].line}`."
    return text


_MARK = {"fails": "❌ Fails", "holds": "✅ Holds, with proof", "no failures found": "➖ No failures found", "not assessed": "❔ Not assessed"}


def _team(team: TeamPlan, profile: Profile, model: str | None, calls: int) -> list[str]:
    langs = ", ".join(f"{k} ({n})" for k, n in profile.languages.most_common(5)) or "none"
    out = ["## Team built for this review", "",
           f"Size **{team.size.name}** ({team.points} complexity points): {profile.lines:,} lines, {count(len(profile.components), 'component')}, languages {langs}, "
           f"{count(profile.signals['web'], 'file')} with entry points, {count(profile.systems, 'live system')}, {count(profile.workloads, 'container or service', 'containers or services')}.", "",
           "| Agent | How many | Why |", "|---|---|---|"]
    out += [f"| {r.name} | {r.count} | {_md_escape(r.why)} |" for r in team.roles]
    if team.not_needed:
        out += ["", "Not called, because there is nothing for them here: " + ", ".join(team.not_needed) + "."]
    if model:
        out += ["", f"Calls to the model: {calls} of {team.budget} allowed. Covering everything would take about {team.needed_calls}."]
    elif team.needed_calls:
        out += ["", f"With an LLM, this project would get a team of about {team.needed_calls} calls."]
    return out + [""]


def _controls(controls: list[ControlResult]) -> list[str]:
    tally = Counter(c.state for c in controls)
    out = ["## Control scorecard", "",
           "For each control: what it guarantees, against whom and how we know. \"No failures found\" does not mean it is secure: it means that the rules did not see it fail.", "",
           f"Fail: **{tally['fails']}** · Hold with proof: **{tally['holds']}** · No failures found: **{tally['no failures found']}** · "
           f"Not assessed: **{tally['not assessed']}** · Not applicable: {tally['not applicable']}", "",
           "| Control | Property | State | Evidence |", "|---|---|---|---|"]
    order = {"fails": 0, "not assessed": 1, "no failures found": 2, "holds": 3}
    shown = sorted((c for c in controls if c.state in order), key=lambda c: (order[c.state], c.worst or "P9"))
    for c in shown:
        more = f" (+{c.findings - 1})" if c.findings > 1 else ""
        out.append(f"| {BY_ID[c.control].title} | {BY_ID[c.control].property} | {_MARK[c.state]}{f' ({c.worst})' if c.worst else ''} | {_md_escape(c.evidence)}{more} |")
    failing = [c for c in shown if c.state == "fails"]
    if failing:
        out += ["", "<details><summary>What each failing control should guarantee</summary>", ""]
        out += [f"- **{BY_ID[c.control].title}**: {BY_ID[c.control].guarantee}. Against {BY_ID[c.control].adversary}." for c in failing] + ["", "</details>"]
    pending = [c for c in shown if c.state == "not assessed"]
    if pending:
        out += ["", "Questions that remain open, for a person or for a run with an LLM:", ""] + [f"- **{BY_ID[c.control].title}:** {BY_ID[c.control].question}" for c in pending]
    return out + [""]


def _infrastructure(topology: network.Topology, snapshots: list[Snapshot]) -> list[str]:
    if topology.empty and not snapshots:
        return []
    out = ["## Infrastructure and network", ""]
    if snapshots:
        out += ["| System | Observed |", "|---|---|"] + [f"| {s.name} | {_md_escape('; '.join(f'{k}: {v}' for k, v in s.facts.items()))} |" for s in snapshots] + [""]
    paths = network.attack_paths(topology)
    if paths:
        out += ["### Paths from outside to what matters", "",
                "Each arrow is something the configuration allows, assuming that the previous step was compromised. A firewall outside these systems could cut the first one.", ""]
        out += [f"{i}. {_md_escape(network.show_path(p))}" for i, p in enumerate(paths, 1)] + [""]
    if diagram := network.mermaid(topology):
        out += _fence(diagram, "mermaid") + [""]
    if snapshots:
        total = sum(len(s.log) for s in snapshots)
        out += [f"The systems were read with {count(total, 'read-only command')}; all of them are in `access-log.json`.", ""]
    return out


def build_audit_report(*, target: str, findings: list[CodeFinding], assets: list[CodeFinding], cves: list[Finding],
                       plan: list[Wave], edits: list[Edit], rejected: list[Rejected], gaps: list[str], warnings: list[str],
                       summary: str, mosca: Mosca, model: str | None, n_files: int, calls: int, top: int,
                       branch: str | None, pr_url: str | None, tests: str | None, controls: list[ControlResult], team: TeamPlan,
                       profile: Profile, topology: network.Topology, snapshots: list[Snapshot], known: Check) -> str:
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
        f"- **Files analyzed:** {n_files}",
        *([f"- **Known vulnerabilities:** {count(known.packages, 'package')} compared with " + ", ".join(f"{s.name} ({s.updated or 'not available'})" for s in known.sources)] if known.sources else []), "",
        "## Executive summary", "", summary, "",
        "## Indicators", "",
        "| P1 | P2 | P3 | P4 | Retroactive risk | Resistant public key | Dependency CVEs | Changes ready |",
        "|---|---|---|---|---|---|---|---|",
        f"| {by_priority['P1']} | {by_priority['P2']} | {by_priority['P3']} | {by_priority['P4']} | {sum(f.hndl for f in live)} | "
        f"{f'{good} of {total}' if total else '—'} | {len(cves)} | {len(edits)} |", "",
    ]
    if tests_findings:
        out += [f"Not counted: {count(len(tests_findings), 'finding')} in tests, examples or documentation.", ""]

    out += _controls(controls) + _infrastructure(topology, snapshots) + _team(team, profile, model, calls)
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
        out += ["## Dependency vulnerabilities", "", "| Priority | Vulnerability | Package | Installed | Fix | Imported in | Published | Being exploited |", "|---|---|---|---|---|---|---|---|"]
        out += [f"| {c.priority} | {c.cve} | {_code(c.package)} | {_md_escape(c.installed_version)} | {'remove it' if c.malicious else _md_escape(c.fixed_version or 'no fix')} | {_code(describe(c)) if imported(c) else describe(c)} | {c.published or '—'} | {'Yes' if c.in_kev else 'No'} |" for c in cves[:top]]
        out += [""] + _more(len(cves), top)
        out += [x for c in cves if c.malicious for x in ("", f"**{_md_escape(c.package)} is a malicious package.** {_md_escape(c.remediation)}")]
        if any(c.used_in and not imported(c) for c in cves):
            out += ["", "Start with what your code imports. \"No import found\" does not mean safe: another package can use it, or it can be loaded by its name."]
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

    out += ["## What this review did not prove", ""]
    out.append("- It is a photograph: it does not watch what happens afterwards, nor does it attack the system to confirm that a finding is exploitable.")
    if not snapshots:
        out.append("- No live system was inspected: what is deployed may differ from what the repository says.")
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
