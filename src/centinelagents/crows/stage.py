"""The animation: a list of frames, each with what the crows do and what has happened until then."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from .art import WIDE, WIDTH
from .story import Act, Step, Story

FPS = 12
HOME = {"red": 0, "blue": WIDTH - WIDE}


@dataclass(frozen=True)
class Crow:
    team: str
    pose: str = "perch"
    gone: float = 0  # how much of it is loose pixels


@dataclass
class Frame:
    crows: tuple[Crow, Crow] = (Crow("red"), Crow("blue"))
    log: list[Step] = field(default_factory=list)
    score: tuple[int, int, int] = (0, 0, 0)  # open, patched, refuted


def _fly(team: str, t: float) -> Crow:
    """It beats its wings, and leaves some pixels behind."""
    beat = int(t * FPS)
    return Crow(team, ("up", "up", "up", "level", "down", "down", "level")[beat % 7], .04 + .02 * (beat % 4))


def _together(t: float) -> Frame:
    return Frame((_fly("red", t), _fly("blue", t + .3)))


def _argue(t: float) -> Frame:
    """A caw, and an answer. Each one is sure that it is right."""
    beat = int(t * 4) % 6
    return Frame((Crow("red", "caw" if beat in (0, 2) else "perch"), Crow("blue", "caw" if beat in (3, 5) else "perch")))


def _show_off(t: float) -> Frame:
    """Red gives it everything. Blue leans in to look, and is not impressed."""
    return Frame((_fly("red", t), Crow("blue", "peer" if 1 < t < 2.2 else "perch")))


def _copy(t: float) -> Frame:
    """Blue looks away for a moment and then does the same, better."""
    return Frame((Crow("red", "peer" if int(t * 2) % 2 else "perch"), _fly("blue", t)))


def idle(t: float) -> Frame:
    """What they get up to while the agents work. They arrive as loose pixels."""
    if t < 1:
        return Frame((Crow("red", "up", 1 - t), Crow("blue", "up", 1 - t)))
    t -= 1
    return (_together, _argue, _show_off, _copy)[int(t / 3) % 4](t % 3)


def _react(act: Act, t: float) -> Frame:
    """A short reaction to one result."""
    if act.outcome == "open":  # red found a way in, and everybody has to know
        return Frame((_fly("red", t) if t < .5 else Crow("red", "caw"), Crow("blue", "peer")))
    if act.outcome == "patched":  # blue has it handled, and knows it
        return Frame((Crow("red"), Crow("blue", "perch" if t < .2 else "shades")))
    return Frame((Crow("red", "perch", min(1, t * 1.4)), Crow("blue")))  # it was nothing: what red found falls apart, and red with it


def perform(story: Story) -> Iterator[Frame]:
    """The results, one at a time."""
    score, log = (0, 0, 0), []
    for act in story.acts:
        for i in range(FPS // 2):  # red shows what it found
            yield Frame((Crow("red", "peer" if i < 3 else "perch"), Crow("blue")), [*log, act.step(False)], score)
        score = tuple(n + act.times * (act.outcome == outcome) for n, outcome in zip(score, ("open", "patched", "dud")))
        log.append(act.step(True))
        for i in range(FPS):
            frame = _react(act, i / FPS)
            frame.log, frame.score = list(log), score
            yield frame
    pose = "shades" if story.patched and not story.open else "perch"  # everything that was found has a checked patch
    yield Frame((Crow("red", pose), Crow("blue", pose)), [*log, story.ending()], (story.open, story.patched, story.duds))
