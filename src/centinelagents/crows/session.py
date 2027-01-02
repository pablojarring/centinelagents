"""After the audit, `centinel` stays open: you can ask about each finding without leaving the terminal."""

from __future__ import annotations

from pathlib import Path

import typer

from ..usage import describe, imported
from .story import clean, tell
from .terminal import replay

_HELP = "number: details · more: the whole list · patch: the changes · replay: watch it again · again: check again · quit"
_COLOURS = {"P1": typer.colors.RED, "P2": typer.colors.YELLOW}


def _rows(state: dict) -> list[tuple[str, str, list[str]]]:
    """(priority, title, details) of everything that was found, the most urgent first."""
    fixed = {e.finding_id for e in state["edits"]}
    rows = [(f.priority, f"{f.title} · {f.file}:{f.line}" + ("  [patch ready]" if f.id in fixed else ""),
             [f.snippet, f.explanation, f"Fix: {f.remediation}" if f.remediation else "", f"A skeptic doubts it: {f.verdict_reason}" if f.verdict == "disputed" else ""])
            for f in state["findings"] if not f.in_test]
    rows += [(c.priority, f"{c.package} {c.installed_version} · {c.cve}" + ("  [being exploited]" if c.in_kev else ""), [c.title, f"Your code imports it in {describe(c)}" if imported(c) else "", c.remediation or ""]) for c in state.get("cves", [])]
    return sorted(rows, key=lambda r: r[0])


def _list(rows: list, limit: int) -> None:
    for i, (priority, title, _) in enumerate(rows[:limit], 1):
        typer.echo(f"{i:4}  {typer.style(priority, fg=_COLOURS.get(priority))}  {clean(title, 150)}")
    if len(rows) > limit:
        typer.echo(f"      … and {len(rows) - limit} more")


def talk(state: dict, project: str, out_dir: Path) -> bool:
    """Returns True if the person wants to check the folder again."""
    rows = _rows(state)
    typer.echo()
    _list(rows, 8)
    typer.echo(f"\n{_HELP}")
    while True:
        try:
            order = input("centinel › ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            typer.echo()
            return False
        if order in {"q", "quit", "exit"}:
            return False
        if order == "again":
            return True
        if order == "replay":
            replay(tell(state, project))
        elif order == "more":
            _list(rows, len(rows))
        elif order == "patch":
            text = state["patch"] or "There are no checked changes this time."
            typer.echo("\n".join("".join(c if c.isprintable() or c == "\t" else "·" for c in line) for line in text.splitlines()))
            if state["patch"]:
                typer.echo(f"\nTo apply it: git apply {out_dir / 'changes.patch'}   (and then run your tests)")
        elif order.isdecimal() and 0 < int(order) <= len(rows):
            priority, title, details = rows[int(order) - 1]
            typer.echo(f"{typer.style(priority, fg=_COLOURS.get(priority))}  {clean(title, 200)}")
            for text in filter(None, details):
                typer.echo(f"    {clean(text, 900)}")
        elif order:
            typer.echo(_HELP)
