"""Interfaz de línea de comandos: `centinel scan <objetivo>`."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer

from .graph import build_graph
from .scanner import ScannerError

app = typer.Typer(help="CentinelAgents: agentes de IA para el triage de vulnerabilidades.", no_args_is_help=True)


@app.callback()
def main() -> None:
    """CentinelAgents."""


@app.command()
def scan(
    target: str = typer.Argument(..., help="Ruta de un repositorio o nombre de una imagen Docker."),
    image: bool = typer.Option(False, "--image", help="Tratar el objetivo como imagen Docker."),
    from_json: Optional[Path] = typer.Option(None, "--from-json", help="Usar un reporte JSON de Trivy existente."),
    offline: bool = typer.Option(False, "--offline", help="No consultar CISA KEV ni EPSS."),
    top: int = typer.Option(10, "--top", min=1, help="Cantidad de hallazgos a detallar."),
    out: Path = typer.Option(Path("reports/informe.md"), "--out", help="Ruta del informe Markdown."),
    fix: bool = typer.Option(False, "--fix", help="Aplicar correcciones en una rama nueva con commit."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Además, subir la rama y abrir un pull request (requiere gh)."),
) -> None:
    """Escanea, prioriza y genera el informe de vulnerabilidades."""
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
        typer.secho(f"Error del escáner: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(state["report"], encoding="utf-8")
    findings = state["findings"]
    p1 = sum(f.priority == "P1" for f in findings)
    typer.echo(f"{len(findings)} hallazgos, {p1} de prioridad P1. Informe: {out}")
    result = state.get("fix_result") or {}
    if result.get("branch"):
        typer.echo(f"Correcciones en la rama {result['branch']} ({len(result.get('fixes', []))} paquetes).")
    if result.get("pr_url"):
        typer.echo(f"Pull request: {result['pr_url']}")
    for w in state.get("warnings", []):
        typer.secho(f"Advertencia: {w}", fg=typer.colors.YELLOW, err=True)
    raise typer.Exit(code=1 if p1 else 0)


if __name__ == "__main__":
    app()
