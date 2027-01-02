"""Turns the results of an audit into a fight. Everything said here comes from them."""

from __future__ import annotations

import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from ..report import count

MAX_DUELS = 7


def clean(text: object, limit: int = 120) -> str:
    """Names and titles come from the code under review: without this, they could send orders to the terminal."""
    flat = "".join(c if unicodedata.category(c)[0] != "C" else " " for c in str(text))
    flat = " ".join(flat.split())
    return flat if len(flat) <= limit else flat[:limit - 1] + "…"


@dataclass(frozen=True)
class Duel:
    weapon: str  # bomb, key, atom, parcel
    outcome: str  # patched, dud, open
    red: str
    blue: str
    times: int = 1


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

    def ending(self) -> tuple[str, str]:
        rest = f" {count(self.unknown, 'control')} could not be assessed." if self.unknown else ""
        if self.open:
            return "red", f"{count(self.open, 'hole')} still open, {self.patched} with a checked patch.{rest}"
        if self.patched:
            return "blue", f"Every hole that was found has a checked patch: apply it and test.{rest}"
        return "draw", f"Red found no way in this time. That is not proof that there is none.{rest}"


def _weapon(f) -> str:
    return "atom" if f.quantum else "key" if f.rule.startswith("SEC-") or f.cwe in {"CWE-798", "CWE-321", "CWE-312"} else "bomb"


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
        answer = ("Patch ready, and checked again: see changes.patch." if done else "A skeptic doubts it, but could not rule it out. Review it by hand." if disputed
                  else first.remediation or "No automatic patch: see the report.")
        acts.append((priority, done, Duel(_weapon(first), "patched" if done else "open", clean(f"{first.title} · {where}", 110), clean(answer, 150), len(group))))
    by_package: dict[str, list] = {}
    for c in state.get("cves", []):
        by_package.setdefault(c.package, []).append(c)
    for package, group in by_package.items():
        worst = min(group, key=lambda c: c.priority)
        name = clean(f"{package} {worst.installed_version}", 60)
        red = f"{name} is a malicious package" if worst.malicious else f"{name}: {count(len(group), 'known vulnerability', 'known vulnerabilities')}, such as {worst.cve}" + (", used in real attacks" if any(c.in_kev for c in group) else "")
        acts.append((worst.priority, False, Duel("parcel", "open", clean(red, 110), clean(worst.remediation or "No fixed version yet: see the report.", 150), len(group))))
    for r in state.get("rejected", []):
        if r.reason.startswith("refuted by the skeptic") or r.reason == "the quoted line does not exist in the file":
            acts.append(("P9", True, Duel("bomb", "dud", clean(f"{r.what} · {r.where}", 110), clean(r.reason[:1].upper() + r.reason[1:], 150))))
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


_DOING = {
    "recon": "mapped the project", "rules": "threw the rule book at every file", "infrastructure": "walked around the walls: containers and networks", "intelligence": "read today's list of known vulnerabilities",
    "make_plan": "built the teams", "dependencies": "shook the packages", "specialist": "sent in a specialist", "investigator": "followed a trail between files", "skeptic": "tried to prove red wrong",
    "consolidate": "put the clues together", "prioritize": "sorted them by real risk", "fixer": "wrote a patch", "validate": "checked the patches again", "write_report": "wrote it all down",
}
_BLUE = {"infrastructure", "intelligence", "skeptic", "prioritize", "fixer", "validate", "write_report"}


def narrate(node: str, update: dict) -> tuple[str, str]:
    """(team, sentence) for each step that the swarm finishes, while the audit runs."""
    team, text = "blue" if node in _BLUE else "red", _DOING.get(node, node)
    if node == "recon" and update.get("files") is not None:
        text += f": {count(len(update['files']), 'file')}"
    elif node == "intelligence" and update.get("known"):
        text += f": {count(update['known'].packages, 'package')} compared"
    elif update.get("raw"):
        text += f": {count(len(update['raw']), 'clue')}"
    return team, clean(text)
