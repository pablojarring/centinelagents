"""The animation: a list of frames, each with what is on the stage and what each crow says."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from math import pi, sin

from .art import HEIGHT, WIDTH
from .story import Duel, Story

FPS = 12
RED, BLUE, NEST = 4, 39, 63  # left side of each one


@dataclass
class Frame:
    figures: list[tuple[str, int, int, bool]] = field(default_factory=list)  # (name, left side, feet, looks left)
    shout: tuple[int, str] | None = None  # (where, what), on the first line
    red: str = ""
    blue: str = ""
    score: tuple[int, int, int] = (0, 0, 0)  # got in, patched, duds


def _crow(team: str, pose: str, x: float, lift: float = 0, soot: bool = False) -> tuple[str, int, int, bool]:
    return f"{team}:soot:{pose}" if soot else f"{team}:{pose}", round(x), HEIGHT - round(lift), team == "blue"


def _arc(t: float, start: tuple[float, float], end: tuple[float, float], height: float) -> tuple[int, int]:
    return round(start[0] + (end[0] - start[0]) * t), round(start[1] + (end[1] - start[1]) * t - sin(pi * t) * height)


def _nest(cracks: int, shake: bool = False) -> tuple[str, int, int, bool]:
    return f"nest{min(cracks, 3)}", NEST + shake, HEIGHT, False


def _hop(t: float) -> int:
    return int(t * 4) % 2


def prowl(t: float, red: str, blue: str) -> Frame:
    """While the audit works: red walks up and down looking for a way in, and blue keeps watch."""
    way, phase = divmod(t / 2.4, 1)
    right = int(way) % 2 == 0
    walker = _crow("red", "step" if int(t * 8) % 2 else "stand", 2 + 15 * (phase if right else 1 - phase))
    return Frame([_nest(0), (*walker[:3], not right), _crow("blue", "stand", BLUE, int(t) % 2 and _hop(t))], None, red, blue)


def _duel(duel: Duel, score: tuple[int, int, int], after: tuple[int, int, int]) -> Iterator[Frame]:
    hand, shield, egg = (RED + 12, 9), (BLUE - 9, 14), (NEST + 3, 15)
    times = f" x{duel.times}" if duel.times > 1 else ""
    for i in range(int(FPS * 2.8)):
        t = i / FPS
        f = Frame(red=duel.red, blue=duel.blue if t > 1 else "", score=after if t > 1.1 else score)
        flight, hit = (t - .5) / .5, t - 1
        red, blue, extra = _crow("red", "stand" if t > .7 else "caw", RED), _crow("blue", "stand", BLUE), []
        cracks = score[0]
        if t < .5:
            red, extra = _crow("red", "wing", RED), [(duel.weapon, RED, 6, False)]
        elif duel.outcome == "open":
            if hit < 0:
                blue, extra = _crow("blue", "wing", BLUE, sin(pi * flight) * 3), [(duel.weapon, *_arc(flight, hand, egg, 9), False)]
            else:
                cracks = after[0]
                red, f.shout = _crow("red", "caw" if _hop(t * 1.5) else "stand", RED, _hop(t * 1.5) * 2), (NEST + 5, f"IT GOT IN{times}")
                blue = _crow("blue", "caw" if hit < .6 else "stand", BLUE, soot=True)
                if hit < .5:
                    extra = [(f"boom{min(2, int(hit * 6))}", NEST + (3 if hit < 1 / 6 else 1 if hit < 1 / 3 else 0), 18, False)]
                elif hit < 1.1:
                    extra = [(f"puff{int(hit * 4) % 2}", NEST + 3, 11, False)]
        elif duel.outcome == "patched":
            extra = [("shield", BLUE - 4, 18, False)]
            if hit < 0:
                extra.append((duel.weapon, *_arc(flight, hand, shield, 6), False))
            elif hit < .45:
                extra.append((duel.weapon, *_arc(hit / .45, shield, (RED + 8, 14), 7), False))
                f.shout = (BLUE - 2, "CLANG")
            else:
                red = _crow("red", "down", RED, soot=True)
                blue = _crow("blue", "caw" if _hop(t * 1.5) else "stand", BLUE, _hop(t * 1.5) * 2)
                f.shout = (BLUE + 8, f"PATCHED{times}")
                if hit < .95:
                    step = min(2, int((hit - .45) * 6))
                    extra.append((f"boom{step}", RED + (7, 5, 4)[step], 18, False))
        elif hit < 0:
            extra = [(duel.weapon, *_arc(flight, hand, (BLUE - 10, HEIGHT), 7), False)]
        else:
            extra = [(duel.weapon, BLUE - 10, HEIGHT, False)] + ([(f"puff{int(hit * 4) % 2}", BLUE - 10, 13, False)] if hit < 1 else [])
            blue, f.shout = _crow("blue", "caw" if _hop(t * 1.5) else "stand", BLUE, _hop(t * 1.5)), (BLUE - 7, "DUD")
        f.figures = [_nest(cracks, duel.outcome == "open" and 0 <= hit < .5 and i % 2 == 0), red, blue, *extra]
        yield f


def _ending(story: Story) -> Iterator[Frame]:
    winner, line = story.ending()
    for i in range(int(FPS * 1.6) + 1):
        up = int(i / FPS * 5) % 2 if i < FPS * 1.6 else 0
        red = _crow("red", "caw" if up else "stand", RED, up * 2) if winner == "red" else _crow("red", "down" if winner == "blue" else "stand", RED, soot=winner == "blue")
        blue = _crow("blue", "caw" if up else "stand", BLUE, up * 2) if winner == "blue" else _crow("blue", "stand", BLUE)
        yield Frame([_nest(story.open), red, blue], (WIDTH // 2, {"red": "RED GOT IN", "blue": "BLUE HOLDS", "draw": "NO WAY IN, YET"}[winner]),
                    line if winner != "blue" else "I'll be back.", line if winner == "blue" else "Your move.", (story.open, story.patched, story.duds))


def perform(story: Story) -> Iterator[Frame]:
    got_in = patched = duds = 0
    for duel in story.duels:
        before = (got_in, patched, duds)
        got_in, patched, duds = got_in + duel.times * (duel.outcome == "open"), patched + duel.times * (duel.outcome == "patched"), duds + duel.times * (duel.outcome == "dud")
        yield from _duel(duel, before, (got_in, patched, duds))
    yield from _ending(story)
