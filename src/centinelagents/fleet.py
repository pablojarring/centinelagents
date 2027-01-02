"""Audits many repositories and systems from one place, and joins the results.

Each target runs in its own process: one that fails, hangs or runs out of memory does not affect the rest. The inventory is a
YAML file that people review and version; Centinel does not go looking for systems on its own.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from . import __version__, deps, feed
from .report import _md_escape, count
from .swarm.access import AccessError, parse_target
from .swarm.catalog import ALGORITHMS
from .swarm.rules import redact_message

PRIORITIES = ("P1", "P2", "P3", "P4")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}")
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/+-]{0,199}")
_REMOTE = re.compile(r"https://[^\s@]+|ssh://[^\s:@]+(?:@[^\s:@]+)?(?::\d+)?/\S+|[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s-]\S*")
_PROTOCOLS = "https:ssh"
_NUMBERS = {"max_llm": 0, "data_years": 0, "migration_years": 0, "crqc_year": 2025}
_OPTIONS = {**_NUMBERS, "rules_only": None, "sudo": None, "offline": None, "owner": None}


class FleetError(Exception):
    """The inventory is not valid, or a target could not be prepared."""


@dataclass
class Target:
    name: str
    source: str = ""
    ref: str = ""
    owner: str = ""
    systems: list[str] = field(default_factory=list)
    rules_only: bool = False
    sudo: bool = False
    offline: bool = False
    max_llm: int = 60
    data_years: int = 10
    migration_years: int = 3
    crqc_year: int = 2035

    @property
    def remote(self) -> bool:
        return bool(_REMOTE.fullmatch(self.source))


@dataclass
class Outcome:
    target: Target
    status: str  # done | unchanged | pending | failed
    detail: str = ""
    commit: str = ""
    seconds: float = 0
    findings: list[dict] = field(default_factory=list)
    dependencies: list[dict] = field(default_factory=list)
    controls: list[dict] = field(default_factory=list)
    changes: int = 0
    cbom: dict = field(default_factory=dict)
    new: int | None = None  # None: there is no previous audit to compare with
    gone: int | None = None
    tasks: list[str] = field(default_factory=list)

    def priority(self, p: str) -> int:
        return sum(f["priority"] == p for f in [*self.findings, *self.dependencies])


def _options(raw: object, where: str) -> dict:
    if not isinstance(raw, dict):
        raise FleetError(f"{where} must be a list of options")
    for key, value in raw.items():
        if key in _NUMBERS and (type(value) is not int or value < _NUMBERS[key]):
            raise FleetError(f"{where}: {key} must be a number from {_NUMBERS[key]} up")
        if key in {"rules_only", "sudo", "offline"} and type(value) is not bool:
            raise FleetError(f"{where}: {key} must be true or false")
        if key == "owner" and not isinstance(value, str):
            raise FleetError(f"{where}: owner must be text")
    return raw


def load(path: Path) -> list[Target]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise FleetError(f"{path} could not be read: {str(exc).splitlines()[0]}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("targets"), list) or not data["targets"]:
        raise FleetError(f"{path} needs a 'targets' list")
    if unknown := set(data) - {"defaults", "targets"}:
        raise FleetError(f"{path}: unknown option {', '.join(sorted(map(str, unknown)))}")
    defaults = _options(data.get("defaults") or {}, "defaults")
    if unknown := set(defaults) - set(_OPTIONS):
        raise FleetError(f"defaults: unknown option {', '.join(sorted(map(str, unknown)))}")
    targets, seen = [], set()
    for i, raw in enumerate(data["targets"], 1):
        where = f"target {i}"
        raw = _options(raw, where)
        name = str(raw.get("name", ""))
        if not _NAME.fullmatch(name):
            raise FleetError(f"{where}: name must have letters, numbers, dots or dashes")
        where = f"target {name}"
        if unknown := set(raw) - {*_OPTIONS, "name", "source", "ref", "systems"}:
            raise FleetError(f"{where}: unknown option {', '.join(sorted(map(str, unknown)))}")
        if name.lower() in {"fleet.md", "fleet.json", "cbom.json"}:
            raise FleetError(f"{where}: that name is used by the results")
        if name.lower() in seen:
            raise FleetError(f"{where}: the name is repeated")
        seen.add(name.lower())
        systems = raw.get("systems") or []
        if not isinstance(systems, list) or not all(isinstance(s, str) for s in systems):
            raise FleetError(f"{where}: systems must be a list of addresses")
        try:
            for s in systems:
                parse_target(s)
        except AccessError as exc:
            raise FleetError(f"{where}: {exc}") from exc
        t = Target(**{**defaults, **raw, "name": name, "source": str(raw.get("source") or ""), "ref": str(raw.get("ref") or ""), "systems": systems})
        if not t.source and not systems:
            raise FleetError(f"{where}: it needs a source or systems")
        if t.ref and (not _REF.fullmatch(t.ref) or not t.remote):
            raise FleetError(f"{where}: ref must be a branch, tag or commit of a remote source")
        if t.source and not t.remote:
            if "://" in t.source or t.source.startswith("-"):
                raise FleetError(f"{where}: source must be a folder or an https or ssh address without a password (git uses your own credentials)")
            folder = (path.parent / t.source).resolve()
            if not folder.is_dir():
                raise FleetError(f"{where}: the folder {folder} does not exist")
            t.source = str(folder)
        targets.append(t)
    return targets


def discover(root: Path) -> str:
    """Inventory with the git repositories found under a folder, to review and complete by hand."""
    found, names = [], Counter()
    for folder, dirs, _ in os.walk(root):
        if (Path(folder) / ".git").exists():
            name = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(folder).resolve().name).strip("-._") or "repository"
            names[name.lower()] += 1
            found.append({"name": name if names[name.lower()] == 1 else f"{name}-{names[name.lower()]}", "source": str(Path(folder).resolve())})
            dirs.clear()
        dirs[:] = sorted(d for d in dirs if d not in {"node_modules", ".venv", "venv"})
    return yaml.safe_dump({"targets": found}, sort_keys=False, allow_unicode=True)


def _git(*args: str, cwd: Path | None = None) -> str:
    """Git with nothing that the repository could use to run something: no hooks, filters, submodules or other protocols."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": _PROTOCOLS, "GIT_LFS_SKIP_SMUDGE": "1"}
    env.setdefault("GIT_SSH_COMMAND", "ssh -oBatchMode=yes -oStrictHostKeyChecking=yes")
    proc = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false", *args],
                          cwd=cwd, capture_output=True, text=True, errors="replace", timeout=900, env=env, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise FleetError(redact_message((proc.stderr.strip().splitlines() or ["git failed"])[-1])[:200])
    return proc.stdout.strip()


def _fetch(t: Target, folder: Path) -> str:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    _git("init", "-q", cwd=folder)
    _git("fetch", "-q", "--depth", "1", "--no-tags", "--", t.source, t.ref or "HEAD", cwd=folder)
    _git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=folder)
    return _git("rev-parse", "HEAD", cwd=folder)


def _commit(folder: Path) -> str:
    """Commit of a local folder, only if it is exactly what is in the folder."""
    try:
        if Path(_git("rev-parse", "--show-toplevel", cwd=folder)).resolve() != folder.resolve() or _git("status", "--porcelain", cwd=folder):
            return ""
        return _git("rev-parse", "HEAD", cwd=folder)
    except (FleetError, OSError, subprocess.TimeoutExpired):
        return ""


def _settings(t: Target, agent: bool) -> str:
    """Changes when the same code could give another result."""
    model = "" if t.rules_only else "agent" if agent else "|".join(os.getenv(v, "") for v in ("CENTINEL_MODEL", "CENTINEL_BASE_URL"))
    return hashlib.sha256(json.dumps([__version__, model, asdict(t)], sort_keys=True).encode()).hexdigest()[:16]


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _news(source: Path, folder: Path, offline: bool) -> bool:
    """The code has not changed, but maybe what is known about its packages has."""
    before: dict[str, set[str]] = {}
    quiet = set()  # known, and not exploited the last time
    for d in _read(folder / "findings.json").get("dependencies", []):
        names = {d["cve"], *d.get("aliases", [])}
        before.setdefault(d["package"].lower(), set()).update(names)
        quiet |= set() if d["in_kev"] else names
    found = feed.check(deps.read(source)[0], offline=offline).findings
    return any(not before.get(f.package.lower(), set()) & {f.cve, *f.aliases} for f in found) or bool(quiet and quiet & feed.exploited(offline=offline)[0].keys())


def _collect(o: Outcome, folder: Path) -> Outcome:
    data = _read(folder / "findings.json")
    o.findings = [f for f in data.get("findings", []) if not f["in_test"]]
    o.dependencies, o.controls, o.changes = data.get("dependencies", []), data.get("controls", []), len(data.get("changes", []))
    o.cbom = _read(folder / "cbom.json")
    return o


def _command(t: Target, source: Path | None, out: Path, agent: bool, resume: bool) -> list[str]:
    options = ["--out-dir", str(out), "--fail-on", "never", "--data-years", str(t.data_years), "--migration-years", str(t.migration_years),
               "--crqc-year", str(t.crqc_year), "--max-llm", str(0 if t.rules_only else t.max_llm)]
    options += ["--offline"] * t.offline + ["--sudo"] * t.sudo
    base = [sys.executable, "-m", "centinelagents.cli"]
    if source is None:
        return [*base, "inspect", *options, "--", *t.systems]
    if agent and not t.rules_only and not t.systems:
        options += ["--agent"] + ["--continue"] * resume
    return [*base, "audit", *options, *(x for s in t.systems for x in ("--system", s)), "--", str(source)]


def _one(t: Target, root: Path, *, agent: bool, resume: bool, force: bool, max_age_days: float, timeout: float) -> Outcome:
    folder, started = root / t.name, time.monotonic()
    folder.mkdir(parents=True, exist_ok=True)
    record, settings = _read(folder / "run.json"), _settings(t, agent)
    checkout = root / ".sources" / t.name
    try:
        # With --continue the code cannot change: the answers belong to the version that was read.
        pending = resume and record.get("status") == "pending" and record.get("settings") == settings
        if resume and record.get("status") == "done" and record.get("settings") == settings:
            return _collect(Outcome(t, "done", commit=record.get("commit", ""), seconds=record.get("seconds", 0), new=record.get("new"), gone=record.get("gone")), folder)
        source, commit = None, ""
        if t.remote:
            source = checkout
            commit = record["commit"] if pending and checkout.is_dir() else _fetch(t, checkout)
        elif t.source:
            source, commit = Path(t.source), _commit(Path(t.source))
        fresh = time.time() - record.get("finished", 0) < max_age_days * 86400
        if not force and commit and not t.systems and fresh and (record.get("status"), record.get("commit"), record.get("settings")) == ("done", commit, settings) and not _news(source, folder, t.offline):
            shutil.rmtree(checkout, ignore_errors=True)
            return _collect(Outcome(t, "unchanged", commit=commit, new=0, gone=0), folder)
        before = set(record.get("ids", [])) if "ids" in record else None
        env = {k: v for k, v in os.environ.items() if not (t.rules_only and k == "CENTINEL_MODEL")}
        proc = subprocess.run(_command(t, source, folder, agent, pending), capture_output=True, text=True, errors="replace", timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        seconds = round(time.monotonic() - started + (record.get("seconds", 0) if pending else 0), 1)
        new_record = {"status": "failed", "commit": commit, "settings": settings, "seconds": seconds} | ({"ids": sorted(before)} if before is not None else {})
        if proc.returncode == 3:
            out = Outcome(t, "pending", commit=commit, seconds=seconds, tasks=sorted(str(p) for p in (folder / "agent" / "tasks").glob("*.md")))
            new_record["status"] = "pending"
        elif proc.returncode == 0:
            out = _collect(Outcome(t, "done", commit=commit, seconds=seconds), folder)
            ids = {f["id"] for f in out.findings} | {f"{d['cve']} {d['package']} {d['installed_version']} {d['target']}" for d in out.dependencies}
            if before is not None:
                out.new, out.gone = len(ids - before), len(before - ids)
            new_record |= {"status": "done", "ids": sorted(ids), "finished": time.time(), "new": out.new, "gone": out.gone}
        else:
            lines = [ln.strip(" │") for ln in proc.stderr.splitlines() if ln.strip(" │╭╮╰╯─")]
            out = Outcome(t, "failed", redact_message(lines[-1] if lines else f"exit code {proc.returncode}")[:300], commit, seconds)
        (folder / "run.json").write_text(json.dumps(new_record), encoding="utf-8")
        if out.status != "pending":
            shutil.rmtree(checkout, ignore_errors=True)  # the audit server does not keep the company's code
        return out
    except subprocess.TimeoutExpired:
        detail = "it did not finish in the time allowed"
    except (FleetError, OSError) as exc:
        detail = redact_message(str(exc))[:300]
    shutil.rmtree(checkout, ignore_errors=True)
    return Outcome(t, "failed", detail, seconds=round(time.monotonic() - started, 1))


def run(targets: list[Target], root: Path, *, jobs: int = 4, agent: bool = False, resume: bool = False, force: bool = False,
        max_age_days: float = 7, timeout: float = 7200, progress=lambda outcome: None) -> list[Outcome]:
    def work(t: Target) -> Outcome:
        out = _one(t, root, agent=agent, resume=resume, force=force, max_age_days=max_age_days, timeout=timeout)
        progress(out)
        return out

    with ThreadPoolExecutor(jobs) as pool:
        return list(pool.map(work, targets))


def estimate(targets: list[Target], root: Path) -> list[tuple[Target, str, int]]:
    """(target, size, calls that would cover everything). Does not call any model."""
    from .swarm.graph import preview

    out = []
    for t in targets:
        checkout = root / ".sources" / t.name
        if not t.source:
            out.append((t, "live systems", 0))
            continue
        try:
            if t.remote:
                _fetch(t, checkout)
            state = preview(checkout if t.remote else t.source)
            out.append((t, f"{state['team'].size.name}, {state['profile'].lines:,} lines", 0 if t.rules_only else state["team"].needed_calls))
        except (FleetError, OSError, subprocess.TimeoutExpired) as exc:
            out.append((t, f"not available: {redact_message(str(exc))[:200]}", 0))
        finally:
            shutil.rmtree(checkout, ignore_errors=True)
    return out


# --- Joined results ---

def _quantum(o: Outcome) -> tuple[int, int, int]:
    """(problems with retroactive risk, resistant public-key uses, total public-key uses)"""
    resistant = total = 0
    for c in o.cbom.get("components", []):
        info = ALGORITHMS.get(_algorithm(c))
        if info and info.primitive in {"pke", "signature", "key-agree", "kem", "combiner", "other"}:
            uses = len(c["evidence"]["occurrences"])
            total += uses
            resistant += uses * (info.status == "resistant")
    return sum(f["hndl"] for f in o.findings), resistant, total


def _algorithm(component: dict) -> str:
    """The name also carries size and curve ("RSA-2048"): the longest known algorithm that starts it."""
    return max((a for a in ALGORITHMS if component["name"] == a or component["name"].startswith(a + "-")), key=len, default="")


def to_cbom(outcomes: list[Outcome]) -> dict:
    """A single cryptographic inventory. Each component says which target it belongs to."""
    components, dependencies = [], []
    for o in outcomes:
        if not o.cbom:
            continue
        ref, children = f"target/{o.target.name}", []
        for c in o.cbom.get("components", []):
            children.append(f"{ref}/{c['bom-ref']}")
            components.append({**c, "bom-ref": children[-1], "properties": [*c.get("properties", []), {"name": "centinel:target", "value": o.target.name}]})
        components.append({"type": "application", "bom-ref": ref, "name": o.target.name, **({"version": o.commit} if o.commit else {})})
        dependencies.append({"ref": ref, "dependsOn": children})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "centinelagents", "version": __version__}]},
                     "component": {"type": "application", "name": "fleet", "bom-ref": "fleet"}},
        "components": components, "dependencies": dependencies,
    }


def to_json(outcomes: list[Outcome]) -> dict:
    out = []
    for o in outcomes:
        hndl, resistant, total = _quantum(o)
        out.append({"name": o.target.name, "owner": o.target.owner, "status": o.status, "detail": o.detail, "commit": o.commit, "seconds": o.seconds,
                    "priorities": {p: o.priority(p) for p in PRIORITIES}, "controls_failing": [c["control"] for c in o.controls if c["state"] == "fails"],
                    "retroactive_risk": hndl, "resistant_public_key": resistant, "total_public_key": total, "changes_ready": o.changes,
                    "new": o.new, "no_longer_seen": o.gone})
    return {"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"), "version": __version__, "targets": out}


def _cell(text: str) -> str:
    return _md_escape(text).replace("`", "'").replace("<", "&lt;") or "—"


def to_markdown(outcomes: list[Outcome], engine: str) -> str:
    reviewed = [o for o in outcomes if o.status in {"done", "unchanged"}]
    missing = [o for o in outcomes if o not in reviewed]
    order = sorted(reviewed, key=lambda o: (tuple(-o.priority(p) for p in PRIORITIES), o.target.name))
    quantum = {o.target.name: _quantum(o) for o in reviewed}
    total = {p: sum(o.priority(p) for o in reviewed) for p in PRIORITIES}
    lines = [
        "# Security and post-quantum readiness across systems", "",
        f"- **Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", f"- **Engine:** {_cell(engine)}",
        f"- **Reviewed:** {len(reviewed)} of {count(len(outcomes), 'target')}", "",
        "## Summary", "",
        f"{sum(total.values())} problems: " + ", ".join(f"{n} {p}" for p, n in total.items()) + ". "
        f"{count(sum(q[0] > 0 for q in quantum.values()), 'target has', 'targets have')} data that can be captured today and decrypted when quantum computers arrive.", "",
    ]
    if missing:
        lines += ["## Not reviewed", "", "Nothing can be said about these. They are not safe: they are unknown.", "", "| Target | Owner | Reason |", "|---|---|---|"]
        lines += [f"| {_cell(o.target.name)} | {_cell(o.target.owner)} | {_cell(o.detail or 'waiting for the answers of the agent')} |" for o in missing] + [""]
    lines += ["## By target", "", "| Target | Owner | P1 | P2 | P3 | P4 | New | No longer seen | Controls that fail | Changes ready |", "|---|---|---|---|---|---|---|---|---|---|"]
    for o in order:
        lines.append(f"| [{_cell(o.target.name)}]({o.target.name}/report.md) | {_cell(o.target.owner)} | " + " | ".join(str(o.priority(p)) for p in PRIORITIES)
                     + f" | {'—' if o.new is None else o.new} | {'—' if o.gone is None else o.gone} | {sum(c['state'] == 'fails' for c in o.controls)} | {o.changes} |")
    lines += ["", "\"No longer seen\" is not proof of a fix: the code may have moved, or a model may have missed it this time.", ""]

    urgent = [(o, f) for o in order for f in o.findings if f["priority"] == "P1"]
    if urgent:
        lines += ["## Fix first", "", "| Target | Problem | Where |", "|---|---|---|"]
        lines += [f"| {_cell(o.target.name)} | {_cell(f['title'])} | `{_cell(f['file'])}:{f['line']}` |" for o, f in urgent[:30]]
        lines += [f"\n{len(urgent) - 30} more in the individual reports."] if len(urgent) > 30 else []
        lines.append("")

    where: dict[str, dict[str, int]] = {}
    titles: dict[str, str] = {}
    for o in reviewed:
        for f in o.findings:
            if f["source"] == "rule":
                where.setdefault(f["rule"], Counter())[o.target.name] += 1
                titles.setdefault(f["rule"], f["title"])
    shared = sorted(((r, w) for r, w in where.items() if len(w) > 1), key=lambda x: (-len(x[1]), -sum(x[1].values()), x[0]))
    if shared:
        lines += ["## Repeated in several targets", "", "Worth solving once, in a shared library, template or policy.", "", "| Problem | Targets | Times |", "|---|---|---|"]
        lines += [f"| {_cell(titles[r])} (`{r}`) | {_cell(', '.join(sorted(w)[:8]) + (f' and {len(w) - 8} more' if len(w) > 8 else ''))} | {sum(w.values())} |" for r, w in shared[:20]] + [""]

    lines += ["## Post-quantum migration", ""]
    pending = sorted((o for o in reviewed if quantum[o.target.name][2] > quantum[o.target.name][1] or quantum[o.target.name][0]),
                     key=lambda o: (-(quantum[o.target.name][0] > 0), -o.target.data_years, -quantum[o.target.name][0], o.target.name))
    if pending:
        lines += ["Suggested order: first the ones with retroactive risk, and among them the ones whose data must stay secret the longest.", "",
                  "| Order | Target | Owner | Years its data must stay secret | Retroactive risk | Resistant public key |", "|---|---|---|---|---|---|"]
        lines += [f"| {i} | {_cell(o.target.name)} | {_cell(o.target.owner)} | {o.target.data_years} | {quantum[o.target.name][0]} | {quantum[o.target.name][1]} of {quantum[o.target.name][2]} |"
                  for i, o in enumerate(pending, 1)] + [""]
    else:
        lines += ["No public-key cryptography that a quantum computer would break was seen in the reviewed targets.", ""]
    algorithms: dict[str, Counter] = {}
    for o in reviewed:
        for c in o.cbom.get("components", []):
            algorithms.setdefault(c["name"], Counter())[o.target.name] += len(c["evidence"]["occurrences"])
    if algorithms:
        words = {"shor": "Broken by a quantum computer", "resistant": "Resistant", "weak": "Already weak today"}
        lines += ["### Cryptography in use", "", "| Algorithm | Situation | Uses | Targets |", "|---|---|---|---|"]
        for name, w in sorted(algorithms.items(), key=lambda x: (-len(x[1]), x[0])):
            status = ALGORITHMS[a].status if (a := _algorithm({"name": name})) else ""
            lines.append(f"| {_cell(name)} | {words.get(status, status or '—')} | {sum(w.values())} | {len(w)} |")
        lines.append("")
    return "\n".join(lines)


def write(outcomes: list[Outcome], root: Path, engine: str) -> list[Path]:
    files = {"fleet.md": to_markdown(outcomes, engine), "fleet.json": json.dumps(to_json(outcomes), ensure_ascii=False, indent=2),
             "cbom.json": json.dumps(to_cbom(outcomes), ensure_ascii=False, indent=2)}
    for name, content in files.items():
        (root / name).write_text(content, encoding="utf-8", newline="")
    return [root / name for name in files]
