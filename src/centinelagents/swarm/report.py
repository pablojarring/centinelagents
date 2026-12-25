"""Informe de auditoría en Markdown."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from ..models import Finding
from ..report import _md_escape
from .catalog import ALGORITHMS, DEPRECATED_AFTER, DISALLOWED_AFTER
from .models import CodeFinding, Edit, Rejected
from .quantum import Mosca, Wave, readiness

_STATUS = {"shor": "Vulnerable a un ordenador cuántico", "clasico": "Débil hoy", "resistente": "Resistente"}


def _code(text: str) -> str:
    """Fragmento en línea que no puede romper la tabla ni el Markdown."""
    return "`" + text.replace("`", "'").replace("|", "¦").replace("\n", " ") + "`"


def _fence(text: str, lang: str = "") -> list[str]:
    mark = "```"
    while mark in text:
        mark += "`"
    return [mark + lang, text, mark]


def _more(total: int, shown: int) -> list[str]:
    return [f"- … y {total - shown} más en `hallazgos.json`."] if total > shown else []


def default_summary(findings: list[CodeFinding], assets: list[CodeFinding], cves: list[Finding], mosca: Mosca) -> str:
    live = [f for f in findings if not f.in_test]
    if not live and not cves:
        return "Las reglas no encontraron problemas en el código analizado."
    p1 = [f for f in live if f.priority == "P1"]
    hndl = [f for f in live if f.hndl]
    good, total = readiness(assets)
    text = f"Se encontraron {len(live)} problemas en el código; {len(p1)} requieren atención inmediata (P1)."
    if hndl:
        text += (f" En {len(hndl)} puntos se cifran datos o se acuerdan claves con criptografía que un ordenador cuántico "
                 "podrá romper, así que la información capturada hoy podría leerse en el futuro.")
    if total:
        text += f" De {total} usos de criptografía de clave pública, {good} ya son resistentes."
    if cves:
        text += f" Las dependencias suman {len(cves)} vulnerabilidades conocidas."
    if p1:
        text += f" Lo primero: {p1[0].title.lower()} en `{p1[0].file}:{p1[0].line}`."
    return text


def build_audit_report(*, target: str, findings: list[CodeFinding], assets: list[CodeFinding], cves: list[Finding],
                       plan: list[Wave], edits: list[Edit], rejected: list[Rejected], gaps: list[str], warnings: list[str],
                       summary: str, mosca: Mosca, model: str | None, n_files: int, calls: int, top: int,
                       branch: str | None, pr_url: str | None, tests: str | None) -> str:
    live = [f for f in findings if not f.in_test]
    tests_findings = [f for f in findings if f.in_test]
    by_priority = Counter(f.priority for f in live)
    good, total = readiness(assets)
    out = [
        "# Auditoría de seguridad y preparación poscuántica", "",
        f"- **Objetivo:** `{target}`",
        f"- **Fecha:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}",
        f"- **Motor:** reglas deterministas{f' + {model} ({calls} llamadas)' if model else ' (sin LLM)'}",
        f"- **Archivos analizados:** {n_files}", "",
        "## Resumen ejecutivo", "", summary, "",
        "## Indicadores", "",
        "| P1 | P2 | P3 | P4 | Riesgo retroactivo | Clave pública resistente | CVE en dependencias | Cambios listos |",
        "|---|---|---|---|---|---|---|---|",
        f"| {by_priority['P1']} | {by_priority['P2']} | {by_priority['P3']} | {by_priority['P4']} | {sum(f.hndl for f in live)} | "
        f"{f'{good} de {total}' if total else '—'} | {len(cves)} | {len(edits)} |", "",
    ]
    if tests_findings:
        out += [f"No se cuentan {len(tests_findings)} hallazgos en pruebas, ejemplos o documentación.", ""]

    if any(f.quantum for f in live):
        out += ["## ¿Hay tiempo para migrar?", "", mosca.explain(), "",
                f"NIST (IR 8547) declara obsoletos RSA, Diffie-Hellman y las curvas elípticas después de {DEPRECATED_AFTER} y los "
                f"prohíbe después de {DISALLOWED_AFTER}. Son plazos para sistemas federales de EE. UU. que el resto de la "
                "industria usa como referencia.", ""]
    if plan:
        out += ["## Plan de trabajo", ""]
        for i, w in enumerate(plan, 1):
            out += [f"### {i}. {w.name}", "", w.goal, "", f"- **Plazo sugerido:** {w.deadline}", f"- **Terminado cuando:** {w.done_when}"]
            if w.findings:
                places = Counter(f.file for f in w.findings)
                shown = places.most_common(8)
                out.append("- **Dónde:** " + ", ".join(f"`{p}`" + (f" ({n})" if n > 1 else "") for p, n in shown)
                           + (f" y {len(places) - len(shown)} archivos más" if len(places) > len(shown) else ""))
            out += [f"- {r}" for r in w.recipes] + [""]

    if live:
        out += [f"## Hallazgos principales ({min(top, len(live))} de {len(live)})", "",
                "| # | Prioridad | Hallazgo | Ubicación | Revisión |", "|---|---|---|---|---|"]
        out += [f"| {i} | {f.priority} | {_md_escape(f.title)} | `{f.file}:{f.line}` | {f.verdict.replace('_', ' ')} |"
                for i, f in enumerate(live[:top], 1)] + [""]
        for i, f in enumerate(live[:top], 1):
            out += [f"### {i}. {f.title} ({f.priority})", "", f"`{f.file}:{f.line}` · {f.cwe or f.rule} · `{f.id}`", "",
                    *_fence(f.snippet, ""), "", f.explanation, "", f"- **Corrección:** {f.remediation}",
                    f"- **Por qué esta prioridad:** {f.rationale}"]
            if f.verdict_reason:
                out.append(f"- **Escéptico:** {f.verdict_reason}")
            out.append("")

    if edits:
        out += ["## Cambios sugeridos", "",
                "Cada cambio se comprobó volviendo a analizar el archivo: el hallazgo desaparece y no aparecen otros. "
                "Eso no garantiza que la aplicación siga funcionando; revisa cada uno y ejecuta tus pruebas.", ""]
        if branch:
            out += [f"- **Rama:** `{branch}`", f"- **Pruebas:** {tests}"] + ([f"- **Pull request:** {pr_url}"] if pr_url else []) + [""]
        else:
            out += ["Para aplicarlos: `git apply cambios.patch`, o repite el análisis con `--fix`.", ""]
        out += ["| Archivo | Cambio | Riesgo | Autor |", "|---|---|---|---|"]
        out += [f"| `{e.file}{f':{e.line}' if e.line else ''}` | {_md_escape(e.explanation)} | {e.risk.replace('_', ' ')} | {e.author} |" for e in edits] + [""]

    if cves:
        out += ["## Vulnerabilidades en dependencias", "", "| Prioridad | CVE | Paquete | Corrección | En CISA KEV |", "|---|---|---|---|---|"]
        out += [f"| {c.priority} | {c.cve} | {_code(c.package)} | {_md_escape(c.fixed_version or 'sin corrección')} | {'Sí' if c.in_kev else 'No'} |" for c in cves[:top]]
        out += ["", "Detalle y corrección automática: `centinel scan`.", ""]

    used = [f for f in assets if f.crypto and not f.in_test]
    if used:
        groups: dict[str, list[CodeFinding]] = {}
        for f in used:
            groups.setdefault(f.crypto.algorithm, []).append(f)
        out += ["## Inventario criptográfico", "", "| Algoritmo | Estado | Usos | Archivos |", "|---|---|---|---|"]
        order = {"shor": 0, "clasico": 1, "resistente": 2}
        for name, items in sorted(groups.items(), key=lambda kv: (order[ALGORITHMS[kv[0]].status], kv[0])):
            out.append(f"| {name} | {_STATUS[ALGORITHMS[name].status]} | {len(items)} | {len({f.file for f in items})} |")
        out += ["", "El detalle por ubicación está en `cbom.json` (CycloneDX 1.6).", ""]

    out += ["## Cobertura y descartes", ""]
    if not model:
        out.append("- Sin LLM solo se aplican las reglas: no se buscan fallos de lógica ni de autorización, ni se siguen datos entre funciones.")
    out += [f"- {g}" for g in gaps]
    if rejected:
        out += ["", f"<details><summary>{len(rejected)} elementos descartados u omitidos</summary>", ""]
        out += [f"- {_md_escape(r.what)} en `{r.where}`: {_md_escape(r.reason)}" for r in rejected[:100]] + _more(len(rejected), 100) + ["", "</details>"]
    out.append("")
    if warnings:
        out += ["## Advertencias", ""] + [f"- {w}" for w in warnings] + [""]
    out += ["---", "Generado por [CentinelAgents](https://github.com/pablojarring/centinelagents). Que no aparezca un problema no "
            "demuestra que no exista: esta auditoría complementa, no sustituye, una revisión experta.", ""]
    return "\n".join(out)


def audit_pr_body(edits: list[Edit], findings: list[CodeFinding], tests: str) -> str:
    by_id = {f.id: f for f in findings}
    lines = ["## Correcciones de seguridad y preparación poscuántica", "", "| Prioridad | Hallazgo | Ubicación | Cambio | Riesgo |", "|---|---|---|---|---|"]
    for e in edits:
        f = by_id[e.finding_id]
        lines.append(f"| {f.priority} | {_md_escape(f.title)} | `{e.file}:{f.line}` | {_md_escape(e.explanation)} | {e.risk.replace('_', ' ')} |")
    lines += ["", f"**Pruebas:** {tests}", "", "### Antes de hacer merge", "", "- [ ] Las pruebas pasan",
              "- [ ] Las versiones desplegadas cumplen los requisitos indicados en cada cambio"]
    if any(e.risk == "migracion_de_datos" for e in edits):
        lines.append("- [ ] Hay un plan para los datos cifrados con el formato anterior")
    lines += ["", "_Generado por [CentinelAgents](https://github.com/pablojarring/centinelagents)._"]
    return "\n".join(lines)
