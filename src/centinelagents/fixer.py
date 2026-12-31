"""Remediation agent: applies fixes to the manifests and opens a pull request.

Supported files:
- requirements*.txt (pip)
- package.json (npm)
- pom.xml (Maven, literal versions)

Safety rules:
- It only touches dependency files and only raises versions.
- It works on a new branch; it never commits to the current branch and never force-pushes.
- It refuses to continue if the files to modify have uncommitted changes.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from packaging.version import InvalidVersion, Version

from .models import Finding
from .report import count

SUPPORTED_TYPES = {"pip", "npm", "pom"}


class FixError(RuntimeError):
    pass


@dataclass
class PackageFix:
    file: str
    package: str
    old: str
    new: str
    cves: list[str] = field(default_factory=list)


@dataclass
class FixPlan:
    fixes: list[PackageFix] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    new_contents: dict[str, str] = field(default_factory=dict)

    @property
    def files(self) -> list[str]:
        return sorted(self.new_contents)


def _first(fixed: str) -> str:
    return fixed.split(",")[0].strip()


def _max_version(versions: list[str]) -> str:
    def key(v: str):
        try:
            return (1, Version(v))
        except InvalidVersion:
            return (0, v)

    return max(versions, key=key)


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _fix_requirements(text: str, package: str, version: str) -> tuple[str, str | None]:
    pattern = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*(?P<spec>[^#;\n]*)(?P<rest>.*)$")
    lines = text.splitlines(keepends=True)
    old = None
    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        m = pattern.match(body.strip())
        if not m or _norm(m.group("name")) != _norm(package):
            continue
        spec = m.group("spec") or ""
        old = spec.strip() or "(no version)"
        op = "==" if old.startswith("==") else ">="
        rest = m.group("rest").strip()
        gap = spec[len(spec.rstrip()):] or " "
        new_line = f"{m.group('name')}{m.group('extras') or ''}{op}{version}" + (f"{gap}{rest}" if rest else "")
        lines[i] = new_line + line[len(body):]
    return "".join(lines), old


def _fix_package_json(text: str, package: str, version: str) -> tuple[str, str | None]:
    data = json.loads(text)
    old = None
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section) or {}
        if package in deps:
            old = deps[package]
            prefix = old[0] if old and old[0] in "^~" else ""
            deps[package] = f"{prefix}{version}"
    if old is None:
        return text, None
    indent = 2
    m = re.search(r'\n(\s+)"', text)
    if m:
        indent = len(m.group(1))
    return json.dumps(data, indent=indent, ensure_ascii=False) + ("\n" if text.endswith("\n") else ""), old


def _fix_pom(text: str, package: str, version: str) -> tuple[str, str | None]:
    artifact = package.split(":")[-1]
    group = package.split(":")[0] if ":" in package else None
    pattern = re.compile(
        r"(<dependency>(?:(?!</dependency>).)*?<artifactId>\s*" + re.escape(artifact)
        + r"\s*</artifactId>(?:(?!</dependency>).)*?<version>\s*)([^<\s]+)(\s*</version>)",
        re.S,
    )
    old = None

    def repl(m: re.Match) -> str:
        nonlocal old
        block = m.group(0)
        if group and f"<groupId>{group}</groupId>" not in re.sub(r"\s", "", block):
            return block
        if m.group(2).startswith("${"):
            old = old or m.group(2)
            return block
        old = m.group(2)
        return m.group(1) + version + m.group(3)

    new = pattern.sub(repl, text)
    if old and old.startswith("${"):
        raise FixError(f"{package} uses the property {old}; update it by hand in <properties>.")
    return new, old


EDITORS = {"pip": _fix_requirements, "npm": _fix_package_json, "pom": _fix_pom}


def plan_fixes(findings: list[Finding], repo_root: str | Path) -> FixPlan:
    """Groups the findings by file and package and computes the fixed content."""
    root = Path(repo_root)
    plan = FixPlan()
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        if not f.has_fix:
            continue
        if f.pkg_type not in SUPPORTED_TYPES:
            plan.skipped.append(f"{f.cve} in {f.package}: type '{f.pkg_type}' is fixed by hand (see report).")
            continue
        groups.setdefault((f.target, f.pkg_type, f.package), []).append(f)

    for (target, pkg_type, package), items in sorted(groups.items()):
        path = root / target
        if not path.is_file():
            plan.skipped.append(f"{package}: file {target} was not found.")
            continue
        version = _max_version([_first(f.fixed_version or "") for f in items])
        if path.name in {"package-lock.json", "npm-shrinkwrap.json"}:  # it has the hash of each package: only npm can rewrite it
            manifest = path.with_name("package.json")
            direct = manifest.is_file() and _fix_package_json(manifest.read_text(encoding="utf-8"), package, version)[1]
            where = f"in `{Path(target).parent}`" if Path(target).parent != Path(".") else "in the project"
            plan.skipped.append(f"{package}: run `npm install {package}@{version}` {where}, which also updates {path.name}." if direct
                                else f"{package}: transitive dependency; run `npm update {package}` {where} and check that it reaches {version}.")
            continue
        current = plan.new_contents.get(target, path.read_text(encoding="utf-8"))
        try:
            updated, old = EDITORS[pkg_type](current, package, version)
        except FixError as exc:
            plan.skipped.append(str(exc))
            continue
        if old is None:
            plan.skipped.append(f"{package}: not declared directly in {target} (transitive dependency).")
            continue
        if updated != current:
            plan.new_contents[target] = updated
            plan.fixes.append(PackageFix(target, package, old, version, sorted({f.cve for f in items})))
    return plan


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise FixError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return proc.stdout.strip()


def _commit(root: Path, message: str) -> None:
    """Commits with the user's identity. If there is none (container, CI), signs as CentinelAgents."""
    identity: list[str] = []
    try:
        _git(root, "var", "GIT_AUTHOR_IDENT")
        _git(root, "var", "GIT_COMMITTER_IDENT")
    except FixError:
        identity = ["-c", "user.name=CentinelAgents", "-c", "user.email=centinel@localhost"]
    _git(root, *identity, "commit", "-q", "-m", message)


def apply_plan(plan: FixPlan, repo_root: str | Path, branch: str | None = None, commit: bool = True) -> str | None:
    """Writes the changes. With commit=True, saves them on a new branch and returns its name."""
    root = Path(repo_root)
    if not plan.new_contents:
        return None
    if commit:
        _git(root, "rev-parse", "--is-inside-work-tree")
        dirty = _git(root, "status", "--porcelain", "--", *plan.files)
        if dirty:
            raise FixError("There are uncommitted changes in files that would be modified:\n" + dirty)
        branch = branch or "centinel/fix-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        _git(root, "switch", "-c", branch)
    for rel, content in plan.new_contents.items():
        (root / rel).write_text(content, encoding="utf-8")
    if commit:
        _git(root, "add", "--", *plan.files)
        cves = sorted({c for fx in plan.fixes for c in fx.cves})
        msg = f"fix(deps): fix {count(len(cves), 'vulnerability', 'vulnerabilities')}\n\n" + "\n".join(
            f"- {fx.package}: {fx.old} -> {fx.new} ({', '.join(fx.cves)})" for fx in plan.fixes
        )
        _commit(root, msg)
    return branch


def pr_body(plan: FixPlan, findings: list[Finding], summary: str) -> str:
    by_cve = {f.cve: f for f in findings}
    rows = []
    for fx in plan.fixes:
        for cve in fx.cves:
            f = by_cve.get(cve)
            kev = "Yes" if f and f.in_kev else "No"
            prio = f.priority if f else "—"
            rows.append(f"| {prio} | {cve} | `{fx.package}` | {fx.old} → {fx.new} | {kev} |")
    lines = [
        "## Automatic vulnerability fix",
        "",
        summary,
        "",
        "| Priority | CVE | Package | Change | In CISA KEV |",
        "|---|---|---|---|---|",
        *rows,
        "",
    ]
    if plan.skipped:
        lines += ["### Need manual review", ""] + [f"- {s}" for s in plan.skipped] + [""]
    lines += [
        "### Before merging",
        "",
        "- [ ] The tests pass",
        "- [ ] I checked that the new versions do not break compatibility",
        "",
        "_Generated by [CentinelAgents](https://github.com/pablojarring/centinelagents)._",
    ]
    return "\n".join(lines)


def open_pull_request(repo_root: str | Path, branch: str, title: str, body: str) -> str:
    """Pushes the branch and opens the PR with GitHub CLI (gh). Returns the PR URL."""
    root = Path(repo_root)
    _git(root, "push", "-u", "origin", branch)
    proc = subprocess.run(
        ["gh", "pr", "create", "--head", branch, "--title", title, "--body", body],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise FixError(proc.stderr.strip() or "gh pr create failed (did you sign in with `gh auth login`?)")
    return proc.stdout.strip().splitlines()[-1]
