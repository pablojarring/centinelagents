"""Exact versions of the third-party packages of a repository, read from its lock files. Nothing is installed or run."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import yaml

from .swarm.inventory import SKIP_DIRS, _list_paths, is_test_path

MAX_BYTES = 40_000_000


@dataclass(frozen=True)
class Package:
    ecosystem: str  # as OSV names it
    name: str
    version: str
    file: str
    kind: str  # as Trivy names it, so that the rest of the pipeline treats both the same


def normal(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def _requirements(text: str) -> list[tuple[str, str]]:
    # "name[extra]==1.2" with nothing after it but a marker, a hash or a comment: with a range the installed version is not known.
    rx = re.compile(r"^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([\w.!+-]+)\s*(?:$|[;#\\]|--hash)")
    return [m.groups() for line in text.splitlines() if (m := rx.match(line))]


def _loose_requirements(text: str) -> int:
    lines = [ln for ln in text.splitlines() if re.match(r"\s*[A-Za-z0-9]", ln)]
    return len(lines) - len(_requirements(text))


def _toml_packages(text: str) -> list[tuple[str, str]]:
    found = []
    for p in tomllib.loads(text).get("package", []):
        source = p.get("source")
        # The project itself and the packages from other folders are not from the public registry.
        local = isinstance(source, dict) and (source.keys() & {"editable", "virtual", "directory", "path", "git"} or source.get("type") in {"directory", "file", "git", "url"})
        if local or "version" not in p:
            continue
        found.append((p["name"], p["version"]))
    return found


def _cargo(text: str) -> list[tuple[str, str]]:
    return [(p["name"], p["version"]) for p in tomllib.loads(text).get("package", []) if str(p.get("source", "")).startswith("registry+")]


def _pipfile(text: str) -> list[tuple[str, str]]:
    data = json.loads(text)
    return [(n, d["version"].lstrip("=")) for s in ("default", "develop") for n, d in data.get(s, {}).items() if str(d.get("version", "")).startswith("==")]


def _npm(text: str) -> list[tuple[str, str]]:
    data, found = json.loads(text), []
    for path, p in (data.get("packages") or {}).items():
        if "node_modules/" in path and p.get("version") and not p.get("link"):
            found.append((p.get("name") or path.rsplit("node_modules/", 1)[1], p["version"]))

    def walk(tree: dict) -> None:
        for name, p in tree.items():
            alias = re.fullmatch(r"npm:(.+)@([^@]+)", str(p.get("version", "")))
            found.append(alias.groups() if alias else (name, str(p.get("version", ""))))
            walk(p.get("dependencies") or {})

    if "packages" not in data:
        walk(data.get("dependencies") or {})
    return [(n, v) for n, v in found if re.match(r"\d", v)]


def _yarn(text: str) -> list[tuple[str, str]]:
    found, names = [], []
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            spec = line.rstrip(":").split(",")[0].strip().strip('"')
            m = re.match(r"(@?[^@]+)@(?:npm:(@?[^@]+)@)?(?!workspace:|patch:|link:|file:)", spec)
            names = [m.group(2) or m.group(1)] if m else []
        elif names and (m := re.match(r'\s+version:?\s+"?([^"\s]+)"?\s*$', line)):
            found.append((names[0], m.group(1)))
            names = []
    return found


def _pnpm(text: str) -> list[tuple[str, str]]:
    found = []
    for key in yaml.safe_load(text).get("packages") or {}:
        m = re.match(r"/?(@?[^@(]+?)(?:@|/(?=\d))(\d[^(_]*)", key)
        if m:
            found.append(m.groups())
    return found


def _gomod(text: str) -> list[tuple[str, str]]:
    body = re.sub(r"(?m)//.*$", "", text)
    found = dict(re.findall(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w-]+(?:/\S+)?)\s+(v\d\S*)\s*$", body))
    for old, only, new, version in re.findall(r"(?m)^\s*(?:replace\s+)?(\S+)(?:\s+(v\S+))?\s+=>\s+(\S+)(?:\s+(v\S+))?\s*$", body):
        if old in found and only in {"", found[old]}:
            del found[old]  # what is built is the replacement; without a version it is a local folder
            if version:
                found[new] = version
    return list(found.items())


def _composer(text: str) -> list[tuple[str, str]]:
    data = json.loads(text)
    return [(p["name"], p["version"].lstrip("v")) for s in ("packages", "packages-dev") for p in data.get(s) or []]


def _gemfile(text: str) -> list[tuple[str, str]]:
    gems = re.search(r"(?ms)^GEM\n(.*?)(?=^\S|\Z)", text)
    # Some gems add the platform to the version: "1.16.0-x86_64-linux".
    return [(n, re.sub(r"-(?:x86|arm|aarch|java|x64|universal).*$", "", v)) for n, v in re.findall(r"(?m)^    (\S+) \(([^)]+)\)$", gems.group(1))] if gems else []


def _nuget(text: str) -> list[tuple[str, str]]:
    return [(n, d["resolved"]) for deps in json.loads(text).get("dependencies", {}).values() for n, d in deps.items() if "resolved" in d]


def _pom(text: str) -> list[tuple[str, str]]:
    # Read as text: an XML parser would have to be protected from entities that expand.
    properties = dict(re.findall(r"<([\w.-]+)>\s*([^<>\s]+)\s*</\1>", next(iter(re.findall(r"(?s)<properties>(.*?)</properties>", text)), "")))
    found = []
    for block in re.findall(r"(?s)<dependency>(.*?)</dependency>", re.sub(r"(?s)<!--.*?-->", "", text)):
        parts = {t: m.group(1) for t in ("groupId", "artifactId", "version") if (m := re.search(rf"<{t}>\s*([^<\s]+)\s*</{t}>", block))}
        version = re.sub(r"\$\{([^}]+)\}", lambda m: properties.get(m.group(1), m.group(0)), parts.get("version", ""))
        if len(parts) == 3 and re.fullmatch(r"[\w.-]+", version):
            found.append((f"{parts['groupId']}:{parts['artifactId']}", version))
    return found


def _gradle(text: str) -> list[tuple[str, str]]:
    return re.findall(r"(?m)^([\w.-]+:[\w.-]+):([^:=\s]+)=", text)


def _actions(text: str) -> list[tuple[str, str]]:
    # Only full versions: "v4" moves, so it does not say what runs.
    return [(n, v) for n, v in re.findall(r"(?m)^\s*(?:-\s*)?uses:\s*['\"]?([\w.-]+/[\w.-]+)[^@\s]*@v?(\d+\.\d+\.\d+)\b", text)]


_READERS = {
    "poetry.lock": ("PyPI", "poetry", _toml_packages), "uv.lock": ("PyPI", "uv", _toml_packages), "pdm.lock": ("PyPI", "pdm", _toml_packages),
    "Pipfile.lock": ("PyPI", "pipenv", _pipfile), "package-lock.json": ("npm", "npm", _npm), "npm-shrinkwrap.json": ("npm", "npm", _npm),
    "yarn.lock": ("npm", "yarn", _yarn), "pnpm-lock.yaml": ("npm", "pnpm", _pnpm), "go.mod": ("Go", "gomod", _gomod), "Cargo.lock": ("crates.io", "cargo", _cargo),
    "composer.lock": ("Packagist", "composer", _composer), "Gemfile.lock": ("RubyGems", "bundler", _gemfile), "packages.lock.json": ("NuGet", "nuget", _nuget),
    "pom.xml": ("Maven", "pom", _pom), "gradle.lockfile": ("Maven", "gradle", _gradle),
}


def _reader(path: str):
    p = PurePosixPath(path)
    if re.fullmatch(r"requirements.*\.txt", p.name) or p.parent.name == "requirements" and p.suffix == ".txt":
        return "PyPI", "pip", _requirements
    if path.startswith(".github/workflows/") and p.suffix in {".yml", ".yaml"}:
        return "GitHub Actions", "github-actions", _actions
    return _READERS.get(p.name)


def read(root: str | Path) -> tuple[list[Package], list[str]]:
    """The packages, and what could not be known."""
    root, found, gaps, aside, loose = Path(root), {}, [], 0, 0
    for rel in _list_paths(root):
        reader, full = _reader(rel), root / rel
        if reader is None or any(part in SKIP_DIRS for part in PurePosixPath(rel).parts[:-1]) or full.is_symlink() or not full.is_file():
            continue
        if is_test_path(rel):
            aside += 1
            continue
        ecosystem, kind, parse = reader
        try:
            if full.stat().st_size > MAX_BYTES:
                raise ValueError("too large")
            text = full.read_text(encoding="utf-8")
            for name, version in parse(text):
                found[(ecosystem, normal(ecosystem, name), version, rel)] = Package(ecosystem, name, version, rel, kind)
            loose += _loose_requirements(text) if kind == "pip" else 0
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, yaml.YAMLError) as exc:
            gaps.append(f"The packages in `{rel}` could not be read ({type(exc).__name__}).")
    if loose:
        gaps.append(f"{loose} Python {'requirement has' if loose == 1 else 'requirements have'} no exact version, so they could not be compared with the known vulnerabilities.")
    if aside:
        gaps.append(f"The packages of tests and examples were not checked ({aside} {'file' if aside == 1 else 'files'}).")
    return list(found.values()), gaps
