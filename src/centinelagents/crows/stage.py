"""The animation: a list of frames, each with what the crows do and what has happened until then."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from .art import EYES, WIDE, WIDTH
from .story import Act, Step, Story

FPS = 12
HOME = {"red": 0, "blue": WIDTH - WIDE}


@dataclass(frozen=True)
class Crow:
    team: str
    pose: str = "stand"
    x: int = 0  # steps toward the middle
    up: int = 0


@dataclass
class Frame:
    crows: tuple[Crow, Crow] = (Crow("red"), Crow("blue"))
    dots: list[tuple[int, int, str]] = field(default_factory=list)
    log: list[Step] = field(default_factory=list)
    score: tuple[int, int, int] = (0, 0, 0)  # open, patched, refuted


def _hunt(t: float) -> Frame:
    """Red chases a bug on the ground. Blue pretends not to look."""
    beat = int(t * 4)
    bug = (12, 14, 13, 14)[beat % 4]
    return Frame((Crow("red", "peck" if beat % 4 == 2 else "step" if beat % 2 else "stand", x=1), Crow("blue", "blink" if beat in (3, 7) else "stand")), [(bug, 7, EYES["red"])])


def _groove(t: float) -> Frame:
    """They nod to a song that only they can hear."""
    beat = int(t * 4) % 2
    return Frame((Crow("red", "bow" if beat else "stand"), Crow("blue", "stand" if beat else "bow")))


def _moonwalk(t: float) -> Frame:
    """Blue slides backwards, and red is impressed."""
    beat = int(t * 6)
    return Frame((Crow("red", "flap" if beat % 6 == 5 else "stand", up=0), Crow("blue", "step" if beat % 2 else "stand", x=max(0, 3 - beat // 4))))


def _jump(t: float) -> Frame:
    beat = int(t * 5) % 4
    return Frame((Crow("red", "flap" if beat == 1 else "stand", up=beat == 1), Crow("blue", "flap" if beat == 3 else "stand", up=beat == 3)))


def idle(t: float) -> Frame:
    """What they do while the agents work."""
    return (_hunt, _groove, _moonwalk, _jump)[int(t / 2.5) % 4](t % 2.5)


def _react(act: Act, t: float) -> Frame:
    hop = t < .25
    if act.outcome == "open":  # red found it, and shows it
        return Frame((Crow("red", "flap" if hop else "stand", up=hop), Crow("blue", "stand" if hop else "blink")), [(WIDE, 1 if hop else 2, EYES["red"])])
    if act.outcome == "patched":  # blue has it under control
        return Frame((Crow("red"), Crow("blue", "flap" if hop else "shades", up=hop)))
    return Frame((Crow("red", "blink"), Crow("blue", "bow")))  # it was nothing


def perform(story: Story) -> Iterator[Frame]:
    """The results, one by one."""
    score, log = (0, 0, 0), []
    for act in story.acts:
        for i in range(int(FPS * .5)):
            frame = Frame((Crow("red", "peck" if i // 2 % 2 else "stand"), Crow("blue")))
            frame.log, frame.score = [*log, act.step(False)], score
            yield frame
        score = tuple(n + act.times * (act.outcome == outcome) for n, outcome in zip(score, ("open", "patched", "dud")))
        log.append(act.step(True))
        for i in range(int(FPS * .9)):
            frame = _react(act, i / FPS)
            frame.log, frame.score = list(log), score
            yield frame
    calm = "shades" if story.patched and not story.open else "stand"
    for i in range(FPS + 1):
        pose = "blink" if calm == "stand" and i in (4, 5) else calm
        yield Frame((Crow("red", pose), Crow("blue", pose)), log=[*log, story.ending()], score=(story.open, story.patched, story.duds))
