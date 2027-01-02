"""Decides the size and shape of the team from what there is to review.

There is no fixed list of agents: a script gets one or two, and a company with twenty services and three servers gets dozens.
Everything that is decided here is explained in the report, including what was left out and what it would cost to cover it.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from .controls import Control, applicable, signals_of
from .models import CodeFinding, SourceFile
from .network import Topology

_MANIFESTS = {"package.json", "pyproject.toml", "setup.py", "requirements.txt", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml",
              "composer.json", "Gemfile", "Dockerfile"}
_WEIGHT = {"web": 5, "token": 4, "password": 4, "sql": 3, "command": 3, "agent_tools": 4, "rag": 3, "ai": 3, "crypto": 3, "personal": 2, "decision": 2, "tls": 1}
_SEVERITY = {"CRITICAL": 8, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class Size:
    name: str
    up_to: float  # complexity points
    shard_chars: int
    steps: int  # turns of each investigator
    rounds: int  # investigation waves
    panel: int  # skeptics per serious LLM finding
    group: int  # controls per investigator


SIZES = (
    Size("small", 6, 24_000, 3, 1, 1, 8),
    Size("medium", 40, 24_000, 5, 2, 1, 5),
    Size("large", 200, 36_000, 6, 3, 3, 3),
    Size("very large", math.inf, 48_000, 8, 4, 3, 2),
)


@dataclass
class Component:
    name: str
    files: int = 0
    lines: int = 0
    risk: int = 0


@dataclass
class Profile:
    files: int = 0
    lines: int = 0
    languages: Counter = field(default_factory=Counter)
    components: list[Component] = field(default_factory=list)
    signals: Counter = field(default_factory=Counter)  # signal -> files
    by_file: dict[str, set[str]] = field(default_factory=dict)
    risk: dict[str, int] = field(default_factory=dict)
    component_of: dict[str, str] = field(default_factory=dict)
    systems: int = 0
    workloads: int = 0
    networks: int = 0

    @property
    def points(self) -> float:
        """Size and variety. Many small pieces are harder to review than one large one."""
        return round(self.lines / 1000 + 2 * max(0, len(self.components) - 1) + max(0, len(self.languages) - 1) + self.signals["web"] / 4
                     + 5 * self.systems + self.workloads / 2 + self.networks, 1)

    @property
    def size(self) -> Size:
        return next(s for s in SIZES if self.points <= s.up_to)

    @property
    def controls(self) -> list[Control]:
        return applicable(k for k, n in self.signals.items() if n)


def _component(path: str, roots: set[str]) -> str:
    parents = [str(p) for p in PurePosixPath(path).parents]
    for p in parents:
        if p in roots and p != ".":
            return p
    parts = PurePosixPath(path).parts[:-1]
    if parts and parts[0] in {"src", "lib", "app", "apps", "packages", "services", "cmd", "internal", "pkg"} and len(parts) > 1:
        return "/".join(parts[:2])
    return parts[0] if parts else "."


def profile(files: list[SourceFile], found: list[CodeFinding], topology: Topology) -> Profile:
    p = Profile()
    live = [f for f in files if not f.in_test]
    roots = {str(PurePosixPath(f.path).parent) for f in live if PurePosixPath(f.path).name in _MANIFESTS}
    datasets = {f.file for f in found if f.rule in {"PRI-REID", "PRI-DATASET"}}
    alarms: Counter = Counter()
    for f in found:
        alarms[f.file] += _SEVERITY[f.severity]
    parts: dict[str, Component] = {}
    code = {"python", "javascript", "java", "go", "rust", "csharp", "php", "ruby", "c", "shell"}
    for sf in live:
        lines = sf.text.count("\n") + 1
        found_signals = signals_of(sf)
        p.by_file[sf.path] = found_signals
        p.signals.update(found_signals)
        p.risk[sf.path] = sum(_WEIGHT.get(s, 0) for s in found_signals) + min(20, alarms[sf.path])
        if sf.lang in code:
            p.languages[sf.lang] += 1
            p.lines += lines
        elif sf.lang in {"docker", "yaml"} or sf.path.endswith(".tf"):
            p.lines += lines
        name = _component(sf.path, roots)
        p.component_of[sf.path] = name
        if sf.lang in code:
            c = parts.setdefault(name, Component(name))
            c.files, c.lines, c.risk = c.files + 1, c.lines + lines, c.risk + p.risk[sf.path]
        if sf.lang in {"requirements", "gomod"} or PurePosixPath(sf.path).name in _MANIFESTS:
            p.signals["deps"] += 1
        if sf.path in datasets:
            p.signals["dataset"] += 1
    p.files = len(files)
    p.components = sorted(parts.values(), key=lambda c: -c.risk)
    p.systems = len(topology.hosts) or int(any(w.live for w in topology.workloads))
    p.workloads, p.networks = len(topology.workloads), len(topology.networks)
    if topology.workloads or any(f.path.endswith(".tf") or f.lang == "docker" for f in live):
        p.signals["infra"] += max(1, len(topology.workloads))
    if p.systems or any(f.live for f in live):
        p.signals["live"] += max(1, p.systems)
    return p


@dataclass(frozen=True)
class Lead:
    """An assignment for an investigator: some questions and where to start."""

    title: str
    controls: tuple[str, ...]
    start: tuple[str, ...]
    round: int = 1
    context: str = ""


@dataclass
class Role:
    name: str
    count: int
    why: str


@dataclass
class TeamPlan:
    size: Size = SIZES[0]
    points: float = 0
    roles: list[Role] = field(default_factory=list)
    not_needed: list[str] = field(default_factory=list)
    needed_calls: int = 0  # to cover everything
    budget: int = 0


def leads(p: Profile, controls: list[Control]) -> list[Lead]:
    """First wave: the applicable controls, grouped by property so that whoever reviews them sees the same files."""
    size, out = p.size, []
    groups: dict[str, list[Control]] = defaultdict(list)
    for c in controls:
        groups[c.property].append(c)
    # In small projects several properties fit in one investigator; in large ones a property is split.
    queue = [c for prop in groups.values() for c in sorted(prop, key=lambda c: c.judged_by_rules)]
    for i in range(0, len(queue), size.group):
        batch = queue[i: i + size.group]
        wanted = {s for c in batch for s in c.applies}
        ranked = sorted((f for f, s in p.by_file.items() if s & wanted or not wanted), key=lambda f: (-p.risk[f], f))
        out.append(Lead(", ".join(c.title for c in batch), tuple(c.id for c in batch), tuple(ranked[:8])))
    return out
