"""Command-line interface: `centinel scan`, `centinel audit` and `centinel pqc-kit`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from .graph import build_graph
from .report import count
from .scanner import ScannerError

app = typer.Typer(help="CentinelAgents: AI agents that audit code and triage vulnerabilities.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """CentinelAgents."""


@app.command()
def scan(
    target: str = typer.Argument(..., help="Path to a repository or name of a Docker image."),
    image: bool = typer.Option(False, "--image", help="Treat the target as a Docker image."),
    from_json: Optional[Path] = typer.Option(None, "--from-json", help="Use an existing Trivy JSON report."),
    offline: bool = typer.Option(False, "--offline", help="Do not query CISA KEV or EPSS."),
    top: int = typer.Option(10, "--top", min=1, help="Number of findings to detail."),
    out: Path = typer.Option(Path("reports/report.md"), "--out", help="Path of the Markdown report."),
    fix: bool = typer.Option(False, "--fix", help="Apply fixes on a new branch with a commit."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Also push the branch and open a pull request (requires gh)."),
) -> None:
    """Scans, prioritizes and generates the vulnerability report."""
    graph = build_graph()
    try:
        state = graph.invoke(
            {
                "target": target,
                "image": image,
                "from_json": str(from_json) if from_json else None,
                "offline": offline,
                "top": top,
                "fix": fix or open_pr,
                "open_pr": open_pr,
            }
        )
    except ScannerError as exc:
        typer.secho(f"Scanner error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(state["report"], encoding="utf-8")
    findings = state["findings"]
    p1 = sum(f.priority == "P1" for f in findings)
    typer.echo(f"{count(len(findings), 'finding')}, {p1} with priority P1. Report: {out}")
    result = state.get("fix_result") or {}
    if result.get("branch"):
        typer.echo(f"Fixes on branch {result['branch']} ({count(len(result.get('fixes', [])), 'package')}).")
    if result.get("pr_url"):
        typer.echo(f"Pull request: {result['pr_url']}")
    for w in state.get("warnings", []):
        typer.secho(f"Warning: {w}", fg=typer.colors.YELLOW, err=True)
    raise typer.Exit(code=1 if p1 else 0)


@app.command()
def audit(
    target: Path = typer.Argument(..., exists=True, file_okay=False, help="Folder of the repository to audit."),
    out_dir: Path = typer.Option(Path("reports/audit"), "--out-dir", help="Results folder."),
    data_years: int = typer.Option(10, "--data-years", min=0, help="Years your data must remain confidential."),
    migration_years: int = typer.Option(3, "--migration-years", min=0, help="Years it would take to migrate the cryptography."),
    crqc_year: int = typer.Option(2035, "--crqc-year", help="Year in which you assume a quantum computer will break RSA."),
    top: int = typer.Option(20, "--top", min=1, help="Number of findings to detail in the report."),
    max_llm: int = typer.Option(60, "--max-llm", min=0, help="Maximum number of LLM calls (0 disables it)."),
    concurrency: int = typer.Option(6, "--concurrency", min=1, help="Agents in parallel."),
    trivy_json: Optional[Path] = typer.Option(None, "--trivy-json", exists=True, help="Existing Trivy JSON report."),
    offline: bool = typer.Option(False, "--offline", help="Do not query CISA KEV or EPSS."),
    fix: bool = typer.Option(False, "--fix", help="Save the validated changes on a new branch."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Also push the branch and open a pull request (requires gh)."),
    test_cmd: Optional[str] = typer.Option(None, "--test-cmd", help="Test command; if it fails, the branch is not created."),
    fail_on: str = typer.Option("P1", "--fail-on", help="Exit with code 1 from this priority up (P1-P4, or 'never')."),
) -> None:
    """Audits all the code with an agent swarm: vulnerabilities, post-quantum cryptography and suggested changes."""
    from .swarm.exporters import to_cbom, to_sarif
    from .swarm.graph import audit as run_audit
    from .swarm.quantum import PRIORITY_ORDER, Mosca

    if fail_on not in {*PRIORITY_ORDER, "never"}:
        raise typer.BadParameter("use P1, P2, P3, P4 or 'never'", param_hint="--fail-on")
    state = run_audit(
        target, offline=offline, trivy_json=str(trivy_json) if trivy_json else None, top=top, max_llm=max_llm,
        concurrency=concurrency, mosca=Mosca(data_years, migration_years, crqc_year), fix=fix, open_pr=open_pr, test_cmd=test_cmd,
    )
    findings, cves = state["findings"], state.get("cves", [])
    outputs = {
        "report.md": state["report"],
        "findings.json": json.dumps({
            "findings": [f.model_dump() for f in findings], "dependencies": [c.model_dump() for c in cves],
            "changes": [e.model_dump() for e in state["edits"]], "rejected": [r.model_dump() for r in state["rejected"]],
        }, ensure_ascii=False, indent=2),
        "results.sarif": json.dumps(to_sarif(findings), ensure_ascii=False, indent=2),
        "cbom.json": json.dumps(to_cbom(state["assets"], target.resolve().name), ensure_ascii=False, indent=2),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    if not (out_dir / ".gitignore").exists():  # the results must not end up in a commit or in the next audit
        (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")
    (out_dir / "changes.patch").unlink(missing_ok=True)  # do not leave the one from a previous audit
    if state["patch"]:
        outputs["changes.patch"] = state["patch"]
    for name, content in outputs.items():
        (out_dir / name).write_text(content, encoding="utf-8", newline="")

    live = [f for f in findings if not f.in_test]
    by_priority = {p: sum(f.priority == p for f in live) for p in PRIORITY_ORDER}
    typer.echo(f"{count(len(live), 'finding')} in {count(len(state['files']), 'file')}: " + ", ".join(f"{n} {p}" for p, n in by_priority.items()) + ".")
    typer.echo(f"{sum(f.hndl for f in live)} with retroactive risk from quantum computers. {count(len(state['edits']), 'validated change')}.")
    if state["branch"]:
        typer.echo(f"Branch: {state['branch']} (tests: {state['tests']})")
    if state["pr_url"]:
        typer.echo(f"Pull request: {state['pr_url']}")
    typer.echo(f"Results: {out_dir}/ ({', '.join(outputs)})")
    for w in state["warnings"] + state["gaps"]:
        typer.secho(f"Warning: {w}", fg=typer.colors.YELLOW, err=True)
    if fail_on != "never":
        limit = PRIORITY_ORDER[fail_on]
        if any(PRIORITY_ORDER[x.priority] <= limit for x in [*live, *cves]):
            raise typer.Exit(code=1)


@app.command("pqc-kit")
def pqc_kit(
    dest: Path = typer.Argument(Path("."), file_okay=False, help="Folder to copy the module to."),
    force: bool = typer.Option(False, "--force", help="Overwrite if it already exists."),
) -> None:
    """Copies a Python module for post-quantum hybrid encryption and signatures into your project."""
    from .swarm.patches import KIT_NAME, kit_source

    path = dest / KIT_NAME
    if path.exists() and not force:
        typer.secho(f"{path} already exists; use --force to overwrite it.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    dest.mkdir(parents=True, exist_ok=True)
    path.write_text(kit_source(), encoding="utf-8")
    typer.echo(f"Copied to {path}. Requires cryptography>=48; check it with: python {path}")


if __name__ == "__main__":
    app()
