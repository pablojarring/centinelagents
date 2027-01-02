"""The animation: a list of frames, each with what is on the scene and what has happened until then."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from math import pi, sin

from .art import FLIGHT, FLY_WIDE, PERCH_WIDE, WIDTH
from .story import Duel, Step, Story

FPS = 15
PERCH = {"red": (-1, 3), "blue": (WIDTH - PERCH_WIDE + 1, 3)}
CLASH = {"red": (-2, -6), "blue": (WIDTH - FLY_WIDE + 2, -6)}  # where they meet in the air
HIT = (2, 2)  # red, with its claws on the egg
EGG, NEST = (65, 37), (55, 61)


@dataclass(frozen=True)
class Figure:
    name: str
    x: float
    y: float
    flipped: bool = False
    spread: float = 0  # from 0, whole, to 1, turned into loose pixels


@dataclass
class Frame:
    figures: list[Figure] = field(default_factory=list)
    sparks: list[tuple[float, float]] = field(default_factory=list)
    flash: bool = False
    log: list[Step] = field(default_factory=list)
    score: tuple[int, int, int] = (0, 0, 0)  # open, patched, refuted


def _ease(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return t * t * (3 - 2 * t)


def _between(t: float, a: tuple[float, float], b: tuple[float, float], rise: float = 0) -> tuple[float, float]:
    k = _ease(t)
    return a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k - sin(pi * k) * rise


def _perched(team: str, pose: str = "perch", spread: float = 0) -> Figure:
    return Figure(f"{team}:{pose}", *PERCH[team], team == "blue", spread)


def _flying(team: str, i: int, at: tuple[float, float], back: bool = False, pose: str = "", spread: float = 0) -> Figure:
    return Figure(f"{team}:{pose or i % FLIGHT}", *at, (team == "blue") != back, spread)


def _egg(cracks: int) -> list[Figure]:
    return [Figure(f"egg{min(cracks, 3)}", *EGG), Figure("nest", *NEST)]


def _claws(i: int, x: float, y: float) -> list[tuple[float, float]]:
    """A cut of light where they hit each other."""
    lean = (1, -1, .4)[i // 2 % 3]
    return [(x + k * lean, y + k) for k in range(-9, 10)]


def prowl(t: float) -> Frame:
    """While the audit works: red circles in front of the moon, looking for a way in, and blue keeps watch."""
    i = int(t * FPS)
    f = Frame(_egg(0))
    if t < .8:
        f.figures += [_perched("red", spread=1 - t / .8), _perched("blue", spread=1 - t / .8)]
        return f
    way, phase = divmod((t - .8) / 2.6, 1)
    left = int(way) % 2 == 0
    x = -4 + 78 * _ease(phase if left else 1 - phase)
    f.figures = [_flying("red", i, (x, -4 + sin(t * 1.7) * 3), not left), *f.figures, _perched("blue")]
    return f


def _duel(duel: Duel, score: tuple[int, int, int], after: tuple[int, int, int]) -> Iterator[Frame]:
    dud, got_in = duel.outcome == "dud", duel.outcome == "open"
    for i in range(int(FPS * (2.2 if dud else 3.1))):
        t = i / FPS
        done = t > (1 if dud else 1.9 if got_in else 1.6)
        now = after if done else score
        f = Frame(log=[duel.step(done)], score=now)
        if t < .25:
            ravens = [_perched("red", "call"), _perched("blue")]
        elif dud:  # it was nothing: red falls apart on its way
            gone = (t - .8) / .7
            ravens = [_perched("blue"), _flying("red", i, _between((t - .25) / 1.1, PERCH["red"], (26, -4), 6), spread=max(0, gone)) if gone < 1 else _perched("red", spread=max(0, 1 - (t - 1.5) / .5))]
        elif t < .9:
            k = (t - .25) / .65
            ravens = [_flying("red", i, _between(k, PERCH["red"], CLASH["red"], 5)), _flying("blue", i + 4, _between(k, PERCH["blue"], CLASH["blue"], 5))]
        elif t < 1.55:  # claw against claw
            push = sin((t - .9) * 13) * 4
            ravens = [_flying("red", i, (CLASH["red"][0] + push, CLASH["red"][1])), _flying("blue", i + 6, (CLASH["blue"][0] + push, CLASH["blue"][1]))]
            f.sparks = _claws(i, 76 + push, 30) if i % 4 < 2 else []
        elif got_in:
            hit = t - 1.9
            if hit < 0:
                ravens = [_flying("blue", i, CLASH["blue"], spread=(t - 1.55) / .6), _flying("red", i, _between((t - 1.55) / .35, CLASH["red"], HIT), pose="strike")]
            else:
                f.flash = hit < .1
                red = _flying("red", i, _between(hit / .8, HIT, (-20, -2), 12), back=True) if hit < .8 else _perched("red")
                blue = _flying("blue", i, CLASH["blue"], spread=.58 + hit) if hit < .4 else _perched("blue", spread=max(0, 1 - (hit - .4) / .5))
                ravens = [blue, red]
        else:
            won = t - 1.55
            red = _flying("red", i, (CLASH["red"][0] - won * 14, CLASH["red"][1] + won * won * 34), spread=.1 + won) if won < .85 else _perched("red", spread=max(0, 1 - (won - .85) / .5))
            blue = _flying("blue", i, CLASH["blue"] if won < .4 else _between((won - .4) / .7, CLASH["blue"], (WIDTH - FLY_WIDE + 14, 0), 6)) if won < 1.1 else _perched("blue")
            ravens = [red, blue]
        f.figures = [*_egg(now[0]), *ravens]
        yield f


def _ending(story: Story) -> Iterator[Frame]:
    for i in range(int(FPS * 1.4) + 1):
        f = Frame([*_egg(story.open), _perched("red"), _perched("blue")], score=(story.open, story.patched, story.duds))
        yield f


def perform(story: Story) -> Iterator[Frame]:
    got_in = patched = duds = 0
    log: list[Step] = []
    for duel in story.duels:
        before = (got_in, patched, duds)
        got_in, patched, duds = got_in + duel.times * (duel.outcome == "open"), patched + duel.times * (duel.outcome == "patched"), duds + duel.times * (duel.outcome == "dud")
        for frame in _duel(duel, before, (got_in, patched, duds)):
            frame.log = [*log, *frame.log]
            yield frame
        log.append(duel.step(True))
    for frame in _ending(story):
        frame.log = [*log, story.ending()]
        yield frame
