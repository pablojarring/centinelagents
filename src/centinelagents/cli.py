"""Command-line interface. Alone, `centinel` opens in the current folder; the rest are `centinel audit`, `inspect`, `fleet`, `scan`, `feed`, `plan`, `model`, `access` and `pqc-kit`."""

from __future__ import annotations

import json
import os
import shlex
import sys
from pathlib import Path
from typing import Optional

import typer

from . import __version__
from .graph import build_graph
from .llm import ModelError, configured, get_llm, private_only, try_model
from .report import count
from .scanner import ScannerError

app = typer.Typer(help="CentinelAgents: AI agents that audit code and triage vulnerabilities.", invoke_without_command=True)


_PLAIN = typer.Option(False, "--plain", help="Only text, without the ravens. It is automatic in CI and in pipes.")


def _version(asked: bool) -> None:
    if asked:
        typer.echo(f"centinel {__version__}")
        raise typer.Exit()


@app.callback()
def main(ctx: typer.Context, plain: bool = _PLAIN, version: bool = typer.Option(False, "--version", callback=_version, is_eager=True, help="Shows the version.")) -> None:
    """Checks the folder you are in for flaws, while two ravens, red and blue, fight over what it finds.

    It reads your code and does not change it. The results are left in reports/audit/.
    """
    if ctx.invoked_subcommand is None:
        _open(plain)


def _check_model(agent: bool = False) -> None:
    """Before starting, so that a wrong configuration does not leave an audit half done or send code where it should not go."""
    try:
        if agent and private_only():
            raise ModelError("CENTINEL_PRIVATE_ONLY is on and with --agent the code goes wherever your coding agent sends it, which Centinel cannot check")
        if not agent:
            get_llm()
    except ModelError as exc:
        typer.secho(f"Model: {exc}.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc


@app.command()
def scan(
    target: str = typer.Argument(..., help="Path to a repository or name of a Docker image."),
    image: bool = typer.Option(False, "--image", help="Treat the target as a Docker image."),
    from_json: Optional[Path] = typer.Option(None, "--from-json", help="Use an existing Trivy JSON report."),
    offline: bool = typer.Option(False, "--offline", help="Do not go to the network for vulnerabilities: use the last lists downloaded."),
    top: int = typer.Option(10, "--top", min=1, help="Number of findings to detail."),
    out: Path = typer.Option(Path("reports/report.md"), "--out", help="Path of the Markdown report."),
    fix: bool = typer.Option(False, "--fix", help="Apply fixes on a new branch with a commit."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Also push the branch and open a pull request (requires gh)."),
) -> None:
    """Scans, prioritizes and generates the vulnerability report."""
    _check_model()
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


# Options shared by `audit` and `inspect`
_OUT = typer.Option(Path("reports/audit"), "--out-dir", help="Results folder.")
_DATA = typer.Option(10, "--data-years", min=0, help="Years your data must remain confidential.")
_MIGRATION = typer.Option(3, "--migration-years", min=0, help="Years it would take to migrate the cryptography.")
_CRQC = typer.Option(2035, "--crqc-year", help="Year in which you assume a quantum computer will break RSA.")
_TOP = typer.Option(20, "--top", min=1, help="Number of findings to detail in the report.")
_MAX_LLM = typer.Option(60, "--max-llm", min=0, help="Maximum number of LLM calls (0 disables it). The team adapts to the project within this limit.")
_CONCURRENCY = typer.Option(None, "--concurrency", min=1, help="Agents in parallel (default 10).")
_OFFLINE = typer.Option(False, "--offline", help="Do not go to the network for vulnerabilities: use the last lists downloaded.")
_SUDO = typer.Option(False, "--sudo", help="Use `sudo -n` for the few commands that need it (see `centinel access`).")
_CONNECT = typer.Option(False, "--connect", help="Also connect to the open ports of the machines you name, to see what is reachable and its TLS.")
_FAIL_ON = typer.Option("P1", "--fail-on", help="Exit with code 1 from this priority up (P1-P4, or 'never').")


def _targets(names: list[str]) -> list:
    from .swarm.access import AccessError, parse_target

    try:
        return [parse_target(n) for n in dict.fromkeys(names)]
    except AccessError as exc:
        raise typer.BadParameter(str(exc)) from exc


def _prepare(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    if not (out_dir / ".gitignore").exists():  # the results must not end up in a commit or in the next audit
        (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")


def _questions(host) -> None:
    """There is work for the agent that ran the command: it says what and how to continue. Exit code 3."""
    typer.echo(f"NOT FINISHED: {count(len(host.pending), 'task')} to answer. Read each file and write its answer where it says:")
    for name, problem in sorted(host.pending.items()):
        typer.echo(f"- {host.tasks / name}" + (f" (the previous answer was not valid: {problem})" if problem else ""))
    again = sys.argv[1:] + ([] if "--continue" in sys.argv else ["--continue"])
    typer.echo(f"Then run: centinel {shlex.join(again)}")
    raise typer.Exit(code=3)


def _review(target: Path | None, out_dir: Path, fail_on: str, mosca: tuple[int, int, int], agent: bool = False, resume: bool = False, show: bool = False, **options) -> dict:
    from .host import HostError, HostLLM
    from .swarm.exporters import to_cbom, to_sarif
    from .swarm.graph import audit as run_audit
    from .swarm.quantum import PRIORITY_ORDER, Mosca

    if fail_on not in {*PRIORITY_ORDER, "never"}:
        raise typer.BadParameter("use P1, P2, P3, P4 or 'never'", param_hint="--fail-on")
    if options["max_llm"]:
        _check_model(agent)
    host = None
    if agent:
        _prepare(out_dir)
        try:
            host = HostLLM(out_dir / "agent", resume=resume)
        except HostError as exc:
            raise typer.BadParameter(str(exc), param_hint="--out-dir") from exc
    if show:
        state = _watch(lambda watch: run_audit(target, mosca=Mosca(*mosca), results=out_dir, watch=watch, **options), target.resolve().name)
    else:
        state = run_audit(target, mosca=Mosca(*mosca), results=out_dir, host=host, **options)
    if state is None:
        _questions(host)
    if target is None and not state["snapshots"]:
        for w in state["warnings"]:
            typer.secho(w, fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    findings, cves = state["findings"], state.get("cves", [])
    name = target.resolve().name if target else state["snapshots"][0].name
    outputs = {
        "report.md": state["report"],
        "findings.json": json.dumps({
            "findings": [f.model_dump() for f in findings], "dependencies": [c.model_dump() for c in cves],
            "controls": [c.model_dump() for c in state["controls"]], "topology": state["topology"].model_dump(),
            "changes": [e.model_dump() for e in state["edits"]], "rejected": [r.model_dump() for r in state["rejected"]],
        }, ensure_ascii=False, indent=2),
        "results.sarif": json.dumps(to_sarif(findings), ensure_ascii=False, indent=2),
        "cbom.json": json.dumps(to_cbom(state["assets"], name), ensure_ascii=False, indent=2),
    }
    _prepare(out_dir)
    for optional in ("changes.patch", "access-log.json"):  # do not leave the ones from a previous audit
        (out_dir / optional).unlink(missing_ok=True)
    if state["patch"]:
        outputs["changes.patch"] = state["patch"]
    if state["snapshots"]:
        outputs["access-log.json"] = json.dumps([e for s in state["snapshots"] for e in s.log], ensure_ascii=False, indent=2)
    for file, content in outputs.items():
        (out_dir / file).write_text(content, encoding="utf-8", newline="")

    live = [f for f in findings if not f.in_test]
    by_priority = {p: sum(f.priority == p for f in live) for p in PRIORITY_ORDER}
    where = count(len(state["files"]), "file") + (f" and {count(len(state['snapshots']), 'system')}" if state["snapshots"] else "")
    typer.echo(f"{count(len(live), 'finding')} in {where}: " + ", ".join(f"{n} {p}" for p, n in by_priority.items()) + ".")
    states = [c.state for c in state["controls"]]
    typer.echo(f"Controls: {states.count('fails')} fail, {states.count('holds')} hold with proof, {states.count('no failures found')} without failures found, {states.count('not assessed')} not assessed.")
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
    return state


def _watch(work, project: str) -> dict:
    """The audit with the ravens on the screen."""
    from .crows.story import clean, tell
    from .crows.terminal import watch

    config = configured()
    greeting = f"The code goes to {clean(config.destination, 70)}, for {clean(config.model, 40)}." if config else "Rules only: no code leaves this machine."
    try:
        return watch(work, lambda state: tell(state, project), (clean(project, 60), greeting))
    except KeyboardInterrupt:
        typer.echo("Stopped. This audit was not saved.")
        sys.stdout.flush()
        os._exit(130)  # without waiting for the calls to the model that were on their way


def _open(plain: bool) -> None:
    """`centinel` alone: the folder where you are, like opening a coding agent in it."""
    from .crows.terminal import possible

    here, out_dir = Path.cwd().resolve(), Path("reports/audit")
    if here in {Path.home().resolve(), Path(here.anchor)}:
        typer.echo(f"{here} is not a project. Go to the folder you want to check (cd my-project) and run centinel there. For the other commands: centinel --help")
        raise typer.Exit(code=2)
    show = possible() and not plain
    options = dict(systems=[], top=20, max_llm=60)
    try:
        state = _review(Path("."), out_dir, "never" if show else "P1", (10, 3, 2035), show=show, **options)
        if show and sys.stdin.isatty():
            from .crows.session import talk

            while talk(state, here.name, out_dir):
                state = _review(Path("."), out_dir, "never", (10, 3, 2035), show=True, **options)
    except PermissionError as exc:
        typer.secho(f"The results cannot be written in {exc.filename}. Choose another folder: centinel audit . --out-dir FOLDER", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc


def _can_show() -> bool:
    from .crows.terminal import possible

    return possible()


@app.command()
def audit(
    target: Path = typer.Argument(..., exists=True, file_okay=False, help="Folder of the repository to audit."),
    system: list[str] = typer.Option([], "--system", help="Live system to review together with the code (see `centinel inspect`). Can be repeated."),
    sudo: bool = _SUDO, connect: bool = _CONNECT, out_dir: Path = _OUT, data_years: int = _DATA, migration_years: int = _MIGRATION, crqc_year: int = _CRQC,
    top: int = _TOP, max_llm: int = _MAX_LLM, concurrency: Optional[int] = _CONCURRENCY,
    trivy_json: Optional[Path] = typer.Option(None, "--trivy-json", exists=True, help="Existing Trivy JSON report."),
    offline: bool = _OFFLINE,
    fix: bool = typer.Option(False, "--fix", help="Save the validated changes on a new branch."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Also push the branch and open a pull request (requires gh)."),
    test_cmd: Optional[str] = typer.Option(None, "--test-cmd", help="Test command; if it fails, the branch is not created."),
    fail_on: str = _FAIL_ON,
    agent: bool = typer.Option(False, "--agent", help="The coding agent that runs this command (Claude Code, Codex…) does the job of the model, without an API key."),
    resume: bool = typer.Option(False, "--continue", help="With --agent: goes on with the answers already written."),
    plain: bool = _PLAIN,
) -> None:
    """Audits all the code and its infrastructure with an agent swarm that adapts to the size of the project."""
    if resume and not agent:
        raise typer.BadParameter("only with --agent", param_hint="--continue")
    if agent and system:
        raise typer.BadParameter("live systems change between steps; review them apart with `centinel inspect`", param_hint="--agent")
    _review(target, out_dir, fail_on, (data_years, migration_years, crqc_year), systems=_targets(system), sudo=sudo, connect=connect, offline=offline,
            trivy_json=str(trivy_json) if trivy_json else None, top=top, max_llm=max_llm, concurrency=concurrency, fix=fix, open_pr=open_pr, test_cmd=test_cmd,
            agent=agent, resume=resume, show=not (plain or agent) and _can_show())


@app.command()
def inspect(
    systems: list[str] = typer.Argument(..., help="local, ssh://user@host[:port][/folder], docker://container[/folder] or tls://host:port. Several are reviewed together."),
    sudo: bool = _SUDO, connect: bool = _CONNECT, out_dir: Path = _OUT, data_years: int = _DATA, migration_years: int = _MIGRATION, crqc_year: int = _CRQC,
    top: int = _TOP, max_llm: int = _MAX_LLM, concurrency: Optional[int] = _CONCURRENCY, offline: bool = _OFFLINE, fail_on: str = _FAIL_ON,
) -> None:
    """Reviews live servers and containers, and the network between them. Read-only.

    Only inspect systems that are yours or that you have written permission to review.
    """
    _review(None, out_dir, fail_on, (data_years, migration_years, crqc_year), systems=_targets(systems), sudo=sudo, connect=connect, offline=offline,
            top=top, max_llm=max_llm, concurrency=concurrency)


@app.command()
def plan(target: Path = typer.Argument(..., exists=True, file_okay=False, help="Folder of the repository.")) -> None:
    """Shows the team that would be built for a project and how many calls it would take. Does not call any model."""
    from .swarm.graph import preview

    state = preview(target)
    p, team = state["profile"], state["team"]
    typer.echo(f"Size: {team.size.name} ({team.points} points). {p.lines:,} lines, {count(len(p.components), 'component')}, {count(p.workloads, 'service or container', 'services or containers')}.")
    typer.echo(f"Waves of investigation: up to {team.size.rounds}. Skeptics per serious finding: {team.size.panel}.")
    typer.echo(f"Calls to cover everything: about {team.needed_calls}.")
    typer.echo("Riskiest components: " + (", ".join(f"{c.name} ({c.risk})" for c in p.components[:6]) or "none"))
    typer.echo("Controls that apply: " + ", ".join(c.title for c in p.controls))


@app.command()
def access(user: str = typer.Option("centinel", "--user", help="Account that will log in to the server.")) -> None:
    """Shows every command that can be run on a server, and the minimum sudo permissions for --sudo."""
    from .swarm.access import PROBES, sudoers_policy

    if not user.replace("-", "").replace("_", "").isalnum():
        raise typer.BadParameter("invalid user name", param_hint="--user")
    for p in PROBES.values():
        typer.echo(f"# {p.why}{' (more with sudo)' if p.root else ''}\n{' '.join(p.argv)}")
    typer.echo("\n" + sudoers_policy(user))


@app.command()
def model() -> None:
    """Shows where the code would be sent and checks that the model answers, without sending any code."""
    _check_model()
    config = configured()
    if config is None:
        typer.echo("No model: CENTINEL_MODEL is empty. The audits use only rules, or your coding agent with --agent.")
        return
    typer.echo(f"Model: {config.provider}:{config.model}\nThe code goes to: {config.destination}" + ("" if config.private else " (outside your infrastructure)"))
    if config.in_clear:
        typer.secho("Warning: the address uses http, so the code would travel without encryption.", fg=typer.colors.YELLOW, err=True)
    from .swarm.rules import redact_message

    works, problems = try_model()
    for output, problem in problems.items():
        typer.secho(f"{output} output does not work: {redact_message(problem)[:300]}", fg=typer.colors.YELLOW, err=True)
    if works is None:
        raise typer.Exit(code=2)
    typer.echo(f"It answers correctly with {works} output." + (" Set CENTINEL_OUTPUT=text." if works != config.output and works == "text" else ""))


@app.command("feed")
def feed_command(
    target: Optional[Path] = typer.Argument(None, exists=True, file_okay=False, help="Folder of a repository, to see only what affects its packages."),
    days: int = typer.Option(90, "--days", min=1, help="Without a folder: how far back to look at what is being exploited."),
    offline: bool = _OFFLINE, fail_on: str = _FAIL_ON,
    as_json: bool = typer.Option(False, "--json", help="Print the result as JSON."),
) -> None:
    """Shows what is being attacked today, or which packages of a project are vulnerable. Does not call any model or read the code."""
    from . import deps, feed
    from .enrich import enrich
    from .remediation import remediate_all
    from .scoring import score_all
    from .swarm.quantum import PRIORITY_ORDER

    if fail_on not in {*PRIORITY_ORDER, "never"}:
        raise typer.BadParameter("use P1, P2, P3, P4 or 'never'", param_hint="--fail-on")
    if target is None:
        kev, status = feed.exploited(offline=offline)
        if not kev:
            typer.secho(f"CISA KEV is not available ({status.problem}).", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
        found = feed.trends(kev, days, 15)
        if as_json:
            typer.echo(json.dumps({"updated": status.updated, "days": days, "weaknesses": [{"cwe": c, "times": n, "example": e} for c, n, e in found]}, ensure_ascii=False, indent=2))
            return
        typer.echo(f"What attackers started to exploit in the last {days} days (CISA KEV, {status.updated}, {len(kev):,} in total):")
        for cwe, times, example in found:
            typer.echo(f"{times:4}  {cwe:9} {example}")
        return
    packages, gaps = deps.read(target)
    known = feed.check(packages, offline=offline)
    found, warnings = enrich(known.findings, offline=offline)
    found = remediate_all(score_all(found))
    if as_json:
        typer.echo(json.dumps({"packages": known.packages, "sources": [vars(s) for s in known.sources], "vulnerabilities": [f.model_dump() for f in found], "gaps": gaps + known.gaps + warnings}, ensure_ascii=False, indent=2))
    else:
        typer.echo(f"{count(known.packages, 'package')} compared with " + (", ".join(f"{s.name} ({s.updated or 'not available'})" for s in known.sources) or "nothing: no lock files were found")
                   + f": {count(len(found), 'known vulnerability', 'known vulnerabilities')}.")
        for f in found:
            what = "MALICIOUS PACKAGE, remove it" if f.malicious else f"fixed in {f.fixed_version}" if f.fixed_version else "no fix yet"
            typer.echo(f"{f.priority}  {f.package} {f.installed_version}  {f.cve}  {what}{'  BEING EXPLOITED' if f.in_kev else ''}\n    {f.title}")
        for w in gaps + known.gaps + warnings:
            typer.secho(f"Warning: {w}", fg=typer.colors.YELLOW, err=True)
    if any(not s.updated for s in known.sources):  # something that could not be checked is not a clean result
        raise typer.Exit(code=2)
    if fail_on != "never" and any(PRIORITY_ORDER[f.priority] <= PRIORITY_ORDER[fail_on] for f in found):
        raise typer.Exit(code=1)


@app.command()
def fleet(
    inventory: Path = typer.Argument(..., exists=True, help="YAML file with the repositories and systems to review, or a folder with --discover."),
    out_dir: Path = typer.Option(Path("reports/fleet"), "--out-dir", help="Results folder."),
    jobs: int = typer.Option(4, "--jobs", min=1, max=64, help="Targets reviewed at the same time."),
    plan_only: bool = typer.Option(False, "--plan", help="Only show the size of each target and how many LLM calls it would take."),
    discover: bool = typer.Option(False, "--discover", help="Print an inventory with the git repositories found under the folder, to review and complete."),
    force: bool = typer.Option(False, "--force", help="Also review what has not changed since the last time."),
    max_age: float = typer.Option(7, "--max-age-days", min=0, help="Review again what has not changed after this many days."),
    timeout: float = typer.Option(120, "--timeout", min=1, help="Minutes allowed for each target."),
    fail_on: str = _FAIL_ON,
    agent: bool = typer.Option(False, "--agent", help="The coding agent that runs this command does the job of the model, without an API key."),
    resume: bool = typer.Option(False, "--continue", help="With --agent: goes on with the answers already written."),
) -> None:
    """Audits many repositories and systems, and joins the results in a single report."""
    from . import fleet as many

    if discover:
        if not inventory.is_dir():
            raise typer.BadParameter("--discover needs a folder", param_hint="INVENTORY")
        typer.echo(many.discover(inventory), nl=False)
        return
    if fail_on not in {*many.PRIORITIES, "never"}:
        raise typer.BadParameter("use P1, P2, P3, P4 or 'never'", param_hint="--fail-on")
    if resume and not agent:
        raise typer.BadParameter("only with --agent", param_hint="--continue")
    try:
        targets = many.load(inventory)
    except many.FleetError as exc:
        typer.secho(f"Inventory: {exc}.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc
    _prepare(out_dir)
    if plan_only:
        rows = many.estimate(targets, out_dir)
        for t, size, calls in rows:
            limit = f", limited to {t.max_llm}" if calls > t.max_llm else ""
            typer.echo(f"{t.name}: {size}" + (f", about {calls} calls{limit}" if calls else ", only rules" if t.rules_only else ""))
        typer.echo(f"Total: at most {sum(min(c, t.max_llm) for t, _, c in rows)} calls to the model.")
        return
    if not all(t.rules_only for t in targets):
        _check_model(agent)

    def progress(o) -> None:
        typer.echo(f"{o.target.name}: " + {"done": f"{len(o.findings)} findings", "unchanged": "no changes since the last review",
                                         "pending": count(len(o.tasks), "task") + " to answer", "failed": f"FAILED, {o.detail}"}[o.status])

    outcomes = many.run(targets, out_dir, jobs=jobs, agent=agent, resume=resume, force=force, max_age_days=max_age, timeout=timeout * 60, progress=progress)
    config = configured()
    engine = "rules + the agent that ran it" if agent else f"rules + {config.provider}:{config.model} at {config.destination}" if config else "rules (no LLM)"
    files = many.write(outcomes, out_dir, engine)
    tasks = [t for o in outcomes for t in o.tasks]
    if tasks:
        typer.echo(f"NOT FINISHED: {count(len(tasks), 'task')} to answer. Read each file and write its answer where it says:")
        for t in tasks[:40]:
            typer.echo(f"- {t}")
        if len(tasks) > 40:
            typer.echo(f"The remaining {len(tasks) - 40} will be listed again when you continue.")
        again = sys.argv[1:] + ([] if "--continue" in sys.argv else ["--continue"])
        typer.echo(f"Then run: centinel {shlex.join(again)}")
        raise typer.Exit(code=3)
    typer.echo("Results: " + ", ".join(map(str, files)))
    if any(o.status == "failed" for o in outcomes):
        raise typer.Exit(code=2)
    if fail_on != "never" and any(o.priority(p) for o in outcomes for p in many.PRIORITIES[: many.PRIORITIES.index(fail_on) + 1]):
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
