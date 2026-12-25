"""Interfaz de línea de comandos: `centinel scan`, `centinel audit` y `centinel pqc-kit`."""

from __future__ import annotations

import json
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


@app.command()
def audit(
    target: Path = typer.Argument(..., exists=True, file_okay=False, help="Carpeta del repositorio a auditar."),
    out_dir: Path = typer.Option(Path("reports/auditoria"), "--out-dir", help="Carpeta de resultados."),
    data_years: int = typer.Option(10, "--data-years", min=0, help="Años que tus datos deben seguir siendo confidenciales."),
    migration_years: int = typer.Option(3, "--migration-years", min=0, help="Años que tomaría migrar la criptografía."),
    crqc_year: int = typer.Option(2035, "--crqc-year", help="Año en que asumes que un ordenador cuántico romperá RSA."),
    top: int = typer.Option(20, "--top", min=1, help="Cantidad de hallazgos a detallar en el informe."),
    max_llm: int = typer.Option(60, "--max-llm", min=0, help="Máximo de llamadas al LLM (0 lo desactiva)."),
    concurrency: int = typer.Option(6, "--concurrency", min=1, help="Agentes en paralelo."),
    trivy_json: Optional[Path] = typer.Option(None, "--trivy-json", exists=True, help="Reporte JSON de Trivy existente."),
    offline: bool = typer.Option(False, "--offline", help="No consultar CISA KEV ni EPSS."),
    fix: bool = typer.Option(False, "--fix", help="Guardar los cambios validados en una rama nueva."),
    open_pr: bool = typer.Option(False, "--open-pr", help="Además, subir la rama y abrir un pull request (requiere gh)."),
    test_cmd: Optional[str] = typer.Option(None, "--test-cmd", help="Comando de pruebas; si falla, no se crea la rama."),
    fail_on: str = typer.Option("P1", "--fail-on", help="Terminar con código 1 desde esta prioridad (P1-P4, o 'nunca')."),
) -> None:
    """Audita todo el código con un enjambre de agentes: vulnerabilidades, criptografía poscuántica y cambios sugeridos."""
    from .swarm.exporters import to_cbom, to_sarif
    from .swarm.graph import audit as run_audit
    from .swarm.quantum import PRIORITY_ORDER, Mosca

    if fail_on not in {*PRIORITY_ORDER, "nunca"}:
        raise typer.BadParameter("usa P1, P2, P3, P4 o 'nunca'", param_hint="--fail-on")
    state = run_audit(
        target, offline=offline, trivy_json=str(trivy_json) if trivy_json else None, top=top, max_llm=max_llm,
        concurrency=concurrency, mosca=Mosca(data_years, migration_years, crqc_year), fix=fix, open_pr=open_pr, test_cmd=test_cmd,
    )
    findings, cves = state["findings"], state.get("cves", [])
    outputs = {
        "informe.md": state["report"],
        "hallazgos.json": json.dumps({
            "hallazgos": [f.model_dump() for f in findings], "dependencias": [c.model_dump() for c in cves],
            "cambios": [e.model_dump() for e in state["edits"]], "descartados": [r.model_dump() for r in state["rejected"]],
        }, ensure_ascii=False, indent=2),
        "resultados.sarif": json.dumps(to_sarif(findings), ensure_ascii=False, indent=2),
        "cbom.json": json.dumps(to_cbom(state["assets"], target.resolve().name), ensure_ascii=False, indent=2),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    if not (out_dir / ".gitignore").exists():  # los resultados no deben acabar en un commit ni en la siguiente auditoría
        (out_dir / ".gitignore").write_text("*\n", encoding="utf-8")
    (out_dir / "cambios.patch").unlink(missing_ok=True)  # que no quede el de una auditoría anterior
    if state["patch"]:
        outputs["cambios.patch"] = state["patch"]
    for name, content in outputs.items():
        (out_dir / name).write_text(content, encoding="utf-8", newline="")

    live = [f for f in findings if not f.in_test]
    count = {p: sum(f.priority == p for f in live) for p in PRIORITY_ORDER}
    typer.echo(f"{len(live)} hallazgos en {len(state['files'])} archivos: " + ", ".join(f"{n} {p}" for p, n in count.items()) + ".")
    typer.echo(f"{sum(f.hndl for f in live)} con riesgo retroactivo frente a ordenadores cuánticos. {len(state['edits'])} cambios validados.")
    if state["branch"]:
        typer.echo(f"Rama: {state['branch']} (pruebas: {state['tests']})")
    if state["pr_url"]:
        typer.echo(f"Pull request: {state['pr_url']}")
    typer.echo(f"Resultados: {out_dir}/ ({', '.join(outputs)})")
    for w in state["warnings"] + state["gaps"]:
        typer.secho(f"Advertencia: {w}", fg=typer.colors.YELLOW, err=True)
    if fail_on != "nunca":
        limit = PRIORITY_ORDER[fail_on]
        if any(PRIORITY_ORDER[x.priority] <= limit for x in [*live, *cves]):
            raise typer.Exit(code=1)


@app.command("pqc-kit")
def pqc_kit(
    dest: Path = typer.Argument(Path("."), file_okay=False, help="Carpeta donde copiar el módulo."),
    force: bool = typer.Option(False, "--force", help="Sobrescribir si ya existe."),
) -> None:
    """Copia a tu proyecto un módulo Python de cifrado y firma híbridos poscuánticos."""
    from .swarm.patches import KIT_NAME, kit_source

    path = dest / KIT_NAME
    if path.exists() and not force:
        typer.secho(f"{path} ya existe; usa --force para sobrescribirlo.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    dest.mkdir(parents=True, exist_ok=True)
    path.write_text(kit_source(), encoding="utf-8")
    typer.echo(f"Copiado en {path}. Requiere cryptography>=48; compruébalo con: python {path}")


if __name__ == "__main__":
    app()
