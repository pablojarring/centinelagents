"""Cambios sugeridos: se generan, se validan volviendo a escanear y se aplican en una rama aislada.

Ningún cambio se acepta por confianza. Cada edición, venga de una regla o del LLM, debe:
1. referirse a un hallazgo real del mismo archivo y a un fragmento que existe exactamente una vez;
2. dejar un archivo sintácticamente válido (Python y JSON);
3. hacer desaparecer el hallazgo que dice corregir, sin introducir otros.
"""

from __future__ import annotations

import ast
import difflib
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timezone
from importlib.resources import files as package_files
from pathlib import Path, PurePosixPath

from ..fixer import FixError, _git
from .models import CodeFinding, Edit, Rejected, SourceFile
from .rules import find_secrets, scan_file

KIT_NAME = "centinel_pqc.py"
_MAX_EDIT_LINES = 80

_RANDOM = r"(?<![\w.])random\.(?=(?:choice|choices|randint|random|randrange|getrandbits|sample|randbytes)\()"
# (regla, patrón sobre la línea, reemplazo, explicación, riesgo)
_LINE_FIXES: list[tuple[str, str, str, str, str]] = [
    ("PQC-SSH", r"^(\s*KexAlgorithms[ =]+)", r"\1mlkem768x25519-sha256,",
     "Ofrece primero el intercambio híbrido; los clientes antiguos siguen negociando los clásicos. Requiere OpenSSH ≥ 9.9.", "requiere_prueba"),
    ("PQC-TLS", r"^(\s*ssl_ecdh_curve\s+)", r"\1X25519MLKEM768:",
     "Ofrece primero el grupo híbrido y conserva los clásicos. Requiere nginx con OpenSSL ≥ 3.5.", "requiere_prueba"),
    ("PQC-TLS", r"^(\s*ssl-default-(?:bind|server)-curves\s+)", r"\1X25519MLKEM768:",
     "Ofrece primero el grupo híbrido y conserva los clásicos. Requiere HAProxy con OpenSSL ≥ 3.5.", "requiere_prueba"),
    ("PQC-TLS", r"^(\s*)ssl_protocols\b[^;]*;", r"\1ssl_protocols TLSv1.2 TLSv1.3;",
     "Habilita TLS 1.3, necesario para el intercambio poscuántico, y retira las versiones obsoletas.", "requiere_prueba"),
    ("CRY-TLS-OLD", r"^(\s*)ssl_protocols\b[^;]*;", r"\1ssl_protocols TLSv1.2 TLSv1.3;",
     "Retira las versiones obsoletas. Los clientes que solo hablen TLS 1.0 o 1.1 dejarán de conectar.", "requiere_prueba"),
    ("PQC-TLS", r"(CurvePreferences\s*:\s*\[\]tls\.CurveID\{)", r"\1tls.X25519MLKEM768, ",
     "Ofrece primero el grupo híbrido. Requiere Go ≥ 1.24.", "requiere_prueba"),
    ("CRY-TLS-OLD", r"(MinVersion\s*:\s*tls\.Version)(?:SSL30|TLS10|TLS11)", r"\1TLS12", "Exige TLS 1.2 como mínimo.", "requiere_prueba"),
    ("CRY-TLS-VERIFY", r"(InsecureSkipVerify\s*:\s*)true", r"\1false",
     "Reactiva la verificación. Si el servidor usa una autoridad interna, añade su certificado en RootCAs.", "requiere_prueba"),
    ("CRY-TLS-VERIFY", r"(rejectUnauthorized\s*:\s*)false", r"\1true",
     "Reactiva la verificación. Si el servidor usa una autoridad interna, pásala en la opción ca.", "requiere_prueba"),
    ("CRY-TLS-VERIFY", r"(\bverify\s*=\s*)False", r"\1True",
     "Reactiva la verificación. Si el servidor usa una autoridad interna, pasa la ruta de su certificado en verify.", "requiere_prueba"),
    ("INJ-YAML", r"\byaml\.(?:unsafe_|full_)load\(", "yaml.safe_load(", "Solo carga tipos básicos.", "requiere_prueba"),
    ("INJ-YAML", r"\byaml\.load\(([^(),]+)(?:,\s*(?:Loader\s*=\s*)?yaml\.\w+)?\)", r"yaml.safe_load(\1)", "Solo carga tipos básicos.", "requiere_prueba"),
    ("CRY-RANDOM", _RANDOM, "random.SystemRandom().", "Usa el generador criptográfico del sistema con la misma interfaz.", "bajo"),
    ("INJ-PATH", r"\.extractall\(\)", '.extractall(filter="data")', "Rechaza rutas fuera del destino.", "bajo"),
    ("INJ-PATH", r"\.extractall\(([^()]+)\)", r'.extractall(\1, filter="data")', "Rechaza rutas fuera del destino.", "bajo"),
    ("CFG-DEBUG", r"(\bdebug\s*=\s*|\bDEBUG\s*=\s*)True", r"\1False", "Desactiva la depuración.", "bajo"),
    ("PQC-DEP", r"(?i)^(\s*[\"']?cryptography)\s*(?:==|~=|<=?)\s*[\d.*]+", r"\1>=48",
     "Primera versión que incluye ML-KEM y ML-DSA en sus paquetes. Es un salto de versión mayor: revisa sus notas de cambios.", "requiere_prueba"),
]


def rule_edits(findings: list[CodeFinding], files: dict[str, SourceFile]) -> list[Edit]:
    """Correcciones mecánicas, de una sola línea, para los casos en que el cambio es inequívoco."""
    edits: list[Edit] = []
    touched: set[tuple[str, int]] = set()
    for f in findings:
        if f.source != "regla" or f.in_test or (f.file, f.line) in touched:
            continue
        lines = files[f.file].text.split("\n")
        # Una llamada puede ocupar varias líneas: se busca en las siguientes hasta encontrar el patrón.
        for offset in range(0, 8):
            if f.line - 1 + offset >= len(lines):
                break
            line = lines[f.line - 1 + offset]
            hit = next(((new, why, risk) for rule, rx, repl, why, risk in _LINE_FIXES if rule == f.rule
                        for new in [re.sub(rx, repl, line)] if new != line), None)
            if hit:
                edits.append(Edit(finding_id=f.id, file=f.file, old=line, new=hit[0], line=f.line + offset,
                                  explanation=hit[1], risk=hit[2]))
                touched.add((f.file, f.line))
                break
    return edits


def _apply(text: str, edit: Edit) -> str:
    if edit.line is not None:
        lines = text.split("\n")
        if edit.line > len(lines) or lines[edit.line - 1] != edit.old:
            raise ValueError("la línea ya no coincide con el original")
        lines[edit.line - 1] = edit.new
        return "\n".join(lines)
    count = text.count(edit.old)
    if not edit.old.strip() or count != 1:
        raise ValueError(f"el fragmento a reemplazar aparece {count} veces; debe aparecer exactamente una")
    return text.replace(edit.old, edit.new)


def _counts(sf: SourceFile) -> Counter:
    return Counter(f.rule for f in scan_file(sf) if f.severity not in {"INFO", "LOW"})


def _check(before: SourceFile, after: SourceFile, target: CodeFinding) -> None:
    if after.lang == "python":
        try:
            ast.parse(after.text)
        except SyntaxError as exc:
            raise ValueError(f"el resultado no es Python válido: {exc.msg}") from exc
    if after.lang == "json":
        try:
            json.loads(after.text)
        except json.JSONDecodeError as exc:
            raise ValueError("el resultado no es JSON válido") from exc
    old, new = _counts(before), _counts(after)
    added = {r for r in new if new[r] > old[r]}
    if added:
        raise ValueError(f"introduce hallazgos nuevos ({', '.join(sorted(added))})")
    if target.source == "regla" and target.severity not in {"INFO", "LOW"} and new[target.rule] >= old[target.rule]:
        raise ValueError("el hallazgo sigue presente después del cambio")


def validate(edits: list[Edit], findings: list[CodeFinding], files: dict[str, SourceFile],
             ) -> tuple[list[Edit], dict[str, str], list[Rejected]]:
    """Aplica en memoria las ediciones que pasan los controles. Devuelve (aceptadas, contenidos, rechazadas)."""
    by_id = {f.id: f for f in findings}
    current: dict[str, SourceFile] = {}
    accepted: list[Edit] = []
    rejected: list[Rejected] = []
    done: set[str] = set()
    for edit in edits:
        target = by_id.get(edit.finding_id)
        where = f"{edit.file}:{edit.line or (target.line if target else 0)}"
        try:
            if target is None or edit.file not in files or target.file != edit.file:
                raise ValueError("no corresponde a un hallazgo de ese archivo")
            if edit.finding_id in done:
                raise ValueError("el hallazgo ya tiene un cambio aceptado")
            if "[REDACTADO]" in edit.old or "[REDACTADO]" in edit.new:
                raise ValueError("toca un secreto: debe rotarse a mano")
            if max(edit.old.count("\n"), edit.new.count("\n")) > _MAX_EDIT_LINES:
                raise ValueError(f"cambia más de {_MAX_EDIT_LINES} líneas")
            before = current.get(edit.file, files[edit.file])
            after = before.model_copy(update={"text": _apply(before.text, edit)})
            if after.text == before.text:
                raise ValueError("no cambia nada")
            _check(before, after, target)
        except ValueError as exc:
            rejected.append(Rejected(what=f"cambio ({edit.author})", where=where, reason=str(exc)))
            continue
        current[edit.file] = after
        accepted.append(edit)
        done.add(edit.finding_id)
    return accepted, {path: sf.text for path, sf in current.items()}, rejected


def kit_source() -> str:
    return package_files("centinelagents.kit").joinpath(KIT_NAME).read_text(encoding="utf-8")


def add_kit(contents: dict[str, str], files: dict[str, SourceFile]) -> dict[str, str]:
    """Si un cambio importa el kit poscuántico, lo coloca junto al archivo que lo usa."""
    extra: dict[str, str] = {}
    for path, text in contents.items():
        if path.endswith(".py") and re.search(r"(?m)^\s*(?:from\s+[\w.]*centinel_pqc\s+import|import\s+centinel_pqc)", text):
            dest = (PurePosixPath(path).parent / KIT_NAME).as_posix()
            if dest not in files:
                extra[dest] = kit_source()
    return {**contents, **extra}


def unified_diff(contents: dict[str, str], files: dict[str, SourceFile]) -> str:
    """Parche en formato git, aplicable con `git apply`."""
    out: list[str] = []
    for path in sorted(contents):
        old = files[path].text if path in files else ""
        name = f"a/{path}" if path in files else "/dev/null"
        out.append(f"diff --git a/{path} b/{path}\n" + ("" if path in files else "new file mode 100644\n"))
        for line in difflib.unified_diff(_lines(old), _lines(contents[path]), name, f"b/{path}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _lines(text: str) -> list[str]:
    """Como splitlines(keepends=True), pero solo corta en \\n, igual que git."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def safe_diff(contents: dict[str, str], files: dict[str, SourceFile]) -> str | None:
    """El parche, o None si su contexto expondría un secreto del archivo original."""
    diff = unified_diff(contents, files)
    return None if find_secrets(diff, "conf") else diff


def apply_in_worktree(contents: dict[str, str], repo: str | Path, message: str, branch: str | None = None,
                      test_cmd: str | None = None, timeout: int = 1800) -> tuple[str, str]:
    """Crea una rama con los cambios sin tocar la copia de trabajo del usuario.

    Usa un worktree temporal. Si se da `test_cmd` y falla, no queda ninguna rama. Devuelve (rama, resultado de pruebas).
    """
    root = Path(_git(Path(repo), "rev-parse", "--show-toplevel"))
    prefix = Path(repo).resolve().relative_to(root.resolve())
    dirty = _git(Path(repo), "status", "--porcelain", "--untracked-files=all", "--", *sorted(contents))
    if dirty:
        raise FixError("Hay cambios sin guardar en archivos que se van a modificar:\n" + dirty)
    branch = branch or "centinel/pqc-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    parent = Path(tempfile.mkdtemp(prefix="centinel-"))
    tree = parent / "wt"
    committed = False
    _git(root, "worktree", "add", "-q", "-b", branch, str(tree), "HEAD")
    try:
        paths = []
        for rel, text in contents.items():
            dest = tree / prefix / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            paths.append((prefix / rel).as_posix())
        _git(tree, "add", "--", *paths)
        tests = "no se ejecutaron (usa --test-cmd)"
        if test_cmd:
            try:
                # Es el comando que escribió quien ejecuta la auditoría. centinel: ignora INJ-CMD
                proc = subprocess.run(test_cmd, shell=True, cwd=tree / prefix, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise FixError(f"Las pruebas superaron {timeout} s; no se creó la rama.") from exc
            if proc.returncode != 0:
                tail = "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-15:])
                raise FixError(f"Las pruebas fallaron con los cambios (código {proc.returncode}); no se creó la rama.\n{tail}")
            tests = f"pasaron: `{test_cmd}`"
        _git(tree, "commit", "-q", "-m", message)
        committed = True
        return branch, tests
    finally:
        subprocess.run(["git", "-C", str(root), "worktree", "remove", "--force", str(tree)], capture_output=True)
        shutil.rmtree(parent, ignore_errors=True)
        if not committed:
            subprocess.run(["git", "-C", str(root), "branch", "-D", branch], capture_output=True)
