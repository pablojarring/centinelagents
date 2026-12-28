"""Reconnaissance: which files exist, in which language, and which ones are not analyzed (and why)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

from .models import Rejected, SourceFile

MAX_BYTES = 1_000_000

LANG_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".vue": "javascript", ".svelte": "javascript",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".groovy": "java",
    ".go": "go", ".rs": "rust", ".cs": "csharp", ".php": "php", ".rb": "ruby",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
    ".sh": "shell", ".bash": "shell",
    ".yml": "yaml", ".yaml": "yaml",
    ".conf": "conf", ".cnf": "conf", ".cfg": "conf", ".ini": "conf", ".properties": "conf", ".env": "conf",
    ".tf": "conf", ".toml": "conf", ".json": "json", ".xml": "xml",
    ".csv": "data", ".tsv": "data",
    ".pem": "pem", ".crt": "pem", ".cer": "pem", ".key": "pem",
}
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "third_party", "dist", "build", "target", ".venv", "venv",
    "__pycache__", ".tox", ".mypy_cache", ".next", "site-packages",
}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum", "composer.lock"}
_TEST_PART = re.compile(r"^(tests?|__tests__|spec|specs|testdata|fixtures|examples?|docs?|benchmarks?|e2e|demos?)$", re.I)
_TEST_NAME = re.compile(r"(^test_|^conftest\.py$|_test\.|_spec\.|\.test\.|\.spec\.|Tests?\.(java|kt|cs)$)")


def language_of(path: str) -> str | None:
    p = PurePosixPath(path)
    name = p.name
    if name.startswith("Dockerfile") or name.endswith(".dockerfile") or name == "Containerfile":
        return "docker"
    if name in {"sshd_config", "ssh_config", "sshd-effective"}:
        return "conf"
    if name == "go.mod":
        return "gomod"
    if re.fullmatch(r"requirements.*\.(txt|in)", name):
        return "requirements"
    if name == ".env" or name.startswith(".env."):
        return "conf"
    return LANG_BY_EXT.get(p.suffix.lower())


def is_test_path(path: str) -> bool:
    p = PurePosixPath(path)
    return any(_TEST_PART.match(part) for part in p.parts[:-1]) or bool(_TEST_NAME.search(p.name))


def _list_paths(root: Path) -> list[str]:
    # fsmonitor disabled: the configuration of someone else's repository could use it to run a program.
    cmd = ["git", "-C", str(root), "-c", "core.fsmonitor=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    proc = subprocess.run(cmd, capture_output=True) if shutil.which("git") else None
    if proc is not None and proc.returncode == 0:
        return sorted({os.fsdecode(p) for p in proc.stdout.split(b"\0") if p})
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        found += [(Path(base) / n).relative_to(root).as_posix() for n in names]
    return sorted(found)


def collect(root: str | Path, max_bytes: int = MAX_BYTES, results: str | Path | None = None) -> tuple[list[SourceFile], list[Rejected]]:
    """Reads the analyzable files. Does not follow symbolic links, which could leave the repository."""
    root = Path(root)
    files: list[SourceFile] = []
    skipped: list[Rejected] = []
    inside = Path(results).absolute() if results else None
    if inside and (inside == root.absolute() or not inside.is_relative_to(root.absolute())):
        inside = None
    for rel in _list_paths(root):
        if inside and (root / rel).absolute().is_relative_to(inside):
            if not skipped or skipped[0].reason != "folder of the results":
                skipped.insert(0, Rejected(what="folder", where=str(results), reason="folder of the results"))
            continue
        lang = language_of(rel)
        name = PurePosixPath(rel).name
        if lang is None or name in SKIP_NAMES:
            continue
        full = root / rel
        if any(part in SKIP_DIRS for part in PurePosixPath(rel).parts[:-1]):
            skipped.append(Rejected(what="file", where=rel, reason="third-party or generated code"))
            continue
        if full.is_symlink() or not full.is_file():
            continue
        if not full.resolve().is_relative_to(root.resolve()):
            skipped.append(Rejected(what="file", where=rel, reason="points outside the repository"))
            continue
        if full.stat().st_size > max_bytes:
            skipped.append(Rejected(what="file", where=rel, reason=f"larger than {max_bytes // 1000} KB"))
            continue
        try:
            # newline="" keeps CRLFs: patches must respect the original file.
            with full.open(encoding="utf-8", newline="") as fh:
                text = fh.read()
        except (UnicodeDecodeError, OSError) as exc:
            skipped.append(Rejected(what="file", where=rel, reason=f"could not be read ({type(exc).__name__})"))
            continue
        if not text.strip() or "\0" in text:
            continue
        if lang == "javascript" and len(text) / (text.count("\n") + 1) > 400:
            skipped.append(Rejected(what="file", where=rel, reason="minified"))
            continue
        files.append(SourceFile(path=rel, lang=lang, text=text, in_test=is_test_path(rel)))
    return files, skipped
