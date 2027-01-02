"""The animation: a list of frames, each with what the ravens do and what has happened until then."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from .art import EYES, WIDE, WIDTH
from .story import Act, Step, Story

FPS = 12
HOME = {"red": 0, "blue": WIDTH - WIDE}
MIDDLE = WIDTH // 2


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
    """Red stalks a bug along the ground and pecks at it. Blue watches, unimpressed."""
    beat = int(t * 5)
    bug = MIDDLE - 2 + beat % 3
    red = Crow("red", "peck", x=3) if beat % 4 == 3 else Crow("red", "strut" if beat % 2 else "stand", x=1 + beat % 3)
    blue = Crow("blue", "peer" if beat % 4 == 3 else "stand")
    return Frame((red, blue), [(bug, 11, EYES["red"])] if beat % 4 != 3 else [])


def _cawoff(t: float) -> Frame:
    """A caw, and an answer. The two try to out-caw each other."""
    beat = int(t * 3) % 4
    red = Crow("red", "caw" if beat == 0 else "stand")
    blue = Crow("blue", "caw" if beat == 2 else "stand")
    return Frame((red, blue))


def _dance(t: float) -> Frame:
    """They bob to a beat only they can hear."""
    beat = int(t * 4)
    pose = ("stand", "hop", "flap", "hop")[beat % 4]
    up = pose != "stand"
    off = (beat + 2) % 4
    return Frame((Crow("red", pose, up=up), Crow("blue", ("stand", "hop", "flap", "hop")[off % 4], up=off in (1, 2, 3) and off != 0)))


def _strut(t: float) -> Frame:
    """Blue moonwalks back to its corner; red is into it."""
    beat = int(t * 5)
    blue = Crow("blue", "strut" if beat % 2 else "stand", x=max(0, 3 - beat // 3))
    red = Crow("red", "flap" if beat % 6 == 5 else "peer" if beat % 2 else "stand")
    return Frame((red, blue))


def idle(t: float) -> Frame:
    """What they get up to while the agents work."""
    return (_hunt, _cawoff, _dance, _strut)[int(t / 3) % 4](t % 3)


def _react(act: Act, t: float) -> Frame:
    """A short reaction to one result."""
    early = t < .3
    if act.outcome == "open":  # red found a way in: it crows about it
        red = Crow("red", "flap" if early else "caw", x=2, up=early)
        return Frame((red, Crow("blue", "peer")), [(MIDDLE, 3, EYES["red"])])
    if act.outcome == "patched":  # blue has it handled, and knows it
        return Frame((Crow("red", "stand"), Crow("blue", "hop" if early else "shades", up=early)))
    return Frame((Crow("red", "peer"), Crow("blue", "peer")))  # it was nothing: a shrug


def perform(story: Story) -> Iterator[Frame]:
    """The results, one at a time."""
    score, log = (0, 0, 0), []
    for act in story.acts:
        for i in range(int(FPS * .5)):  # red searches
            frame = Frame((Crow("red", "peck" if i // 2 % 2 else "stand", x=1), Crow("blue", "stand")))
            frame.log, frame.score = [*log, act.step(False)], score
            yield frame
        score = tuple(n + act.times * (act.outcome == outcome) for n, outcome in zip(score, ("open", "patched", "dud")))
        log.append(act.step(True))
        for i in range(int(FPS * .9)):
            frame = _react(act, i / FPS)
            frame.log, frame.score = list(log), score
            yield frame
    win = story.patched and not story.open  # everything that was found has a checked patch
    for i in range(FPS + 1):
        pose = "shades" if win else "peer" if i % 6 in (2, 3) else "stand"
        yield Frame((Crow("red", "stand" if win else pose), Crow("blue", pose)), log=[*log, story.ending()], score=(story.open, story.patched, story.duds))
