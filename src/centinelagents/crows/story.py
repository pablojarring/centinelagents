"""Turns the results of an audit into a fight. Everything said here comes from them."""

from __future__ import annotations

import unicodedata
from collections import Counter
from dataclasses import dataclass, field, replace

from ..report import count

MAX_DUELS = 7


def clean(text: object, limit: int = 120) -> str:
    """Names and titles come from the code under review: without this, they could send orders to the terminal."""
    flat = "".join(c if unicodedata.category(c)[0] != "C" else " " for c in str(text))
    flat = " ".join(flat.split())
    return flat if len(flat) <= limit else flat[:limit - 1] + "…"


@dataclass(frozen=True)
class Step:
    """A line of what is happening."""

    team: str  # red, blue or nobody
    label: str
    text: str
    more: str = ""
    running: bool = False


@dataclass(frozen=True)
class Duel:
    outcome: str  # patched, dud, open
    red: str  # what was found, and where
    blue: str  # the answer
    times: int = 1

    def step(self, done: bool) -> Step:
        if not done:
            return Step("red", "finding", self.red, running=True)
        label = ("refuted" if self.outcome == "dud" else self.outcome) + (f" x{self.times}" if self.times > 1 else "")
        return Step({"open": "red", "patched": "blue"}.get(self.outcome, ""), label, self.red, self.blue)


@dataclass
class Story:
    project: str
    files: int
    duels: list[Duel] = field(default_factory=list)
    patched: int = 0
    open: int = 0
    duds: int = 0
    unknown: int = 0  # controls that nobody could assess

    @property
    def total(self) -> int:
        return self.patched + self.open + self.duds

    def ending(self) -> Step:
        rest = f" {count(self.unknown, 'control')} could not be assessed." if self.unknown else ""
        if self.open:
            return Step("red", "result", f"{self.open} open, {self.patched} with a checked patch.{rest}")
        if self.patched:
            return Step("blue", "result", f"Everything that was found has a checked patch. Apply it and test.{rest}")
        return Step("", "result", f"Nothing found this time. That is not proof that there is nothing.{rest}")


def tell(state: dict, project: str) -> Story:
    """From the final state of the swarm."""
    fixed = {e.finding_id for e in state.get("edits", [])}
    story = Story(clean(project, 40), len(state.get("files", {})), unknown=sum(c.state == "not assessed" for c in state.get("controls", [])))
    rows: dict[tuple, list] = {}
    for f in state.get("findings", []):
        if f.in_test:
            continue
        rows.setdefault((f.priority, f.rule if f.source == "rule" else f.id, f.id in fixed, f.verdict == "disputed"), []).append(f)
    acts = []
    for (priority, _, done, disputed), group in rows.items():
        first, more = group[0], len(group) - 1
        where = f"{first.file}:{first.line}" + (f" and {more} more" if more else "")
        answer = ("Patch ready and checked again: changes.patch" if done else "A skeptic doubts it, but could not rule it out. Review it by hand." if disputed
                  else first.remediation or "No automatic patch: see the report.")
        acts.append((priority, done, Duel("patched" if done else "open", clean(f"{first.title} · {where}", 110), clean(answer, 150), len(group))))
    by_package: dict[str, list] = {}
    for c in state.get("cves", []):
        by_package.setdefault(c.package, []).append(c)
    for package, group in by_package.items():
        worst = min(group, key=lambda c: c.priority)
        name = clean(f"{package} {worst.installed_version}", 60)
        red = f"{name} is a malicious package" if worst.malicious else f"{name}: {count(len(group), 'known vulnerability', 'known vulnerabilities')}, such as {worst.cve}" + (", used in real attacks" if any(c.in_kev for c in group) else "")
        acts.append((worst.priority, False, Duel("open", clean(red, 110), clean(worst.remediation or "No fixed version yet: see the report.", 150), len(group))))
    for r in state.get("rejected", []):
        if r.reason.startswith("refuted by the skeptic") or r.reason == "the quoted line does not exist in the file":
            acts.append(("P9", True, Duel("dud", clean(f"{r.what} · {r.where}", 110), clean(r.reason[:1].upper() + r.reason[1:], 150))))
    tally = Counter()
    for _, _, duel in acts:
        tally[duel.outcome] += duel.times
    story.patched, story.open, story.duds = tally["patched"], tally["open"], tally["dud"]
    acts.sort(key=lambda a: a[0])
    chosen = acts[:MAX_DUELS]
    for outcome in ("patched", "dud"):  # the fight is not only bad news: blue also gets a turn if it earned one
        if not any(a[2].outcome == outcome for a in chosen) and (extra := next((a for a in acts if a[2].outcome == outcome), None)):
            chosen = [*chosen[:MAX_DUELS - 1], extra]
    story.duels = [d for _, _, d in chosen]
    return story


_AGENTS = {  # name on the screen, team, and what it does
    "recon": ("recon", "red", "reading the project"), "rules": ("rules", "red", "checking every file"), "infrastructure": ("network", "red", "mapping containers and what each one can reach"),
    "intelligence": ("intel", "blue", "updating the lists of known vulnerabilities"), "make_plan": ("planner", "blue", "choosing the team"), "dependencies": ("supply chain", "red", "ranking vulnerable packages"),
    "specialist": ("specialist", "red", "reading"), "consolidate": ("consolidate", "blue", "joining the signals"), "investigator": ("investigator", "red", "following a trail"),
    "skeptic": ("skeptic", "blue", "trying to refute"), "prioritize": ("priority", "blue", "ranking by real risk"), "fixer": ("fixer", "blue", "writing a patch"),
    "validate": ("validator", "blue", "scanning each patch again"), "write_report": ("report", "blue", "writing it down"),
}


def started(name: str, given: dict) -> Step:
    """What an agent was given when it started."""
    label, team, text = _AGENTS.get(name, (name, "", ""))
    if name == "specialist":
        label, text = given["shard"].agent, f"reading {given['shard'].label}"
    elif name == "investigator":
        text = given["lead"].title
    elif name in ("skeptic", "fixer") and (batch := given.get("batch")):
        text = f"{text}{' for' if name == 'fixer' else ''} {batch[0].title} · {batch[0].file}:{batch[0].line}" + (f" and {len(batch) - 1} more" if len(batch) > 1 else "")
    return Step(team, clean(label, 16), clean(text), running=True)


def finished(step: Step, name: str, result: dict) -> Step:
    """The same line, with what came out of it."""
    said = {
        "recon": lambda: count(len(result["files"]), "file"), "infrastructure": lambda: count(len(result["topology"].workloads), "service"),
        "intelligence": lambda: f"{count(result['known'].packages, 'package')} compared, {count(len(result['known'].findings), 'known vulnerability', 'known vulnerabilities')}",
        "make_plan": lambda: count(len(result["shards"]), "specialist") if result["shards"] else "rules only, no model", "consolidate": lambda: count(len(result["findings"]), "finding"),
        "dependencies": lambda: f"{len(result['cves'])} ranked", "skeptic": lambda: f"{sum(v[1] == 'refuted' for v in result['verdicts'])} refuted of {len(result['verdicts'])}",
        "validate": lambda: f"{count(len(result['edits']), 'patch', 'patches')} held", "write_report": lambda: "done", "prioritize": lambda: "done",
    }
    try:
        text = said[name]()
    except (KeyError, TypeError, AttributeError):  # a step without that result, or one that failed: its gap is in the report
        text = count(len(result["raw"]), "signal") if "raw" in result else "not completed" if result.get("gaps") else "done"
    return replace(step, more=clean(text), running=False)
