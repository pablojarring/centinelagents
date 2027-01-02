"""The scene: black shapes against the moon. The only colour is in the eyes.

Units: the scene is 152 wide and 76 high. Each dot is a quarter of a character, twice as high as it is wide.
"""

from __future__ import annotations

from functools import lru_cache
from math import cos, pi, radians, sin, sqrt

Point = tuple[float, float]
Shape = tuple[list[Point], str]  # points and colour
Dots = tuple[tuple[int, int, str], ...]

WIDTH, HEIGHT = 152, 76
SKY = ("#23272f", "#2a2f38", "#323842", "#3b414c", "#454c58", "#505764")  # the mist, lighter around the moon
MOON = ("#c4c4bf", "#b4b5b1", "#a3a5a3", "#919494")
FLASH = {"#c4c4bf": "#ffffff", "#b4b5b1": "#f4f4f1", "#a3a5a3": "#e6e7e5", "#919494": "#d6d8d8"}  # when something gets in
BLACK, GLOW = "#050609", "#dcdcd6"
EYES = {"red": "#ff3b43", "blue": "#58bcf7"}
FLIGHT = 12  # drawings of a whole beat of the wings
PERCH_WIDE, FLY_WIDE = 58, 84
MOON_X, MOON_Y, MOON_R = 76, 33, 30


def noise(*numbers: int) -> float:
    """From 0 to 1, always the same for the same numbers: the picture does not depend on chance."""
    h = 2166136261
    for n in numbers:
        h = (h ^ (n & 0xFFFFFFFF)) * 16777619 & 0xFFFFFFFF
        h ^= h >> 13
    return (h * 2654435761 >> 8 & 0xFFFF) / 0xFFFF


def _toward(at: Point, angle: float, far: float) -> Point:
    """0 is right, 90 is down."""
    return at[0] + cos(radians(angle)) * far, at[1] + sin(radians(angle)) * far


def _curve(*points: Point) -> list[Point]:
    """Closed and smooth, through the middle of each side."""
    out = []
    for i, (bx, by) in enumerate(points):
        (ax, ay), (cx, cy) = points[i - 1], points[(i + 1) % len(points)]
        for t in (0, .25, .5, .75):
            u = 1 - t
            out.append((u * u * (ax + bx) / 2 + 2 * u * t * bx + t * t * (bx + cx) / 2, u * u * (ay + by) / 2 + 2 * u * t * by + t * t * (by + cy) / 2))
    return out


def _feather(root: Point, angle: float, long: float, wide: float) -> list[Point]:
    tip, middle = _toward(root, angle, long), _toward(root, angle, long * .6)
    return [_toward(root, angle - 90, wide * .3), _toward(middle, angle - 90, wide / 2), tip, _toward(middle, angle + 90, wide / 2), _toward(root, angle + 90, wide * .3)]


def _line(a: Point, b: Point, wide: float, end: float | None = None) -> list[Point]:
    long = sqrt((b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2) or 1
    nx, ny = (a[1] - b[1]) / long / 2, (b[0] - a[0]) / long / 2
    end = wide if end is None else end
    return [(a[0] + nx * wide, a[1] + ny * wide), (b[0] + nx * end, b[1] + ny * end), (b[0] - nx * end, b[1] - ny * end), (a[0] - nx * wide, a[1] - ny * wide)]


def _head(at: Point, tilt: float, open_: float) -> list[list[Point]]:
    """Heavy bill, flat crown and a shaggy throat. `at` is the middle of the skull."""

    def place(points: list[Point], turn: float = 0) -> list[Point]:
        moved = []
        for x, y in points:
            a = radians(turn)
            x, y = 7 + (x - 7) * cos(a) - (y - 1.5) * sin(a), 1.5 + (x - 7) * sin(a) + (y - 1.5) * cos(a)
            a = radians(tilt)
            moved.append((at[0] + x * cos(a) - y * sin(a), at[1] + x * sin(a) + y * cos(a)))
        return moved

    return [place(_curve((-11, 5), (-11, -4), (-4, -9), (4, -8.6), (9, -4.5), (9, 3), (5, 8), (-4, 9))), place([(5, -6), (13, -5.4), (19, -2.6), (23.6, 1.6), (24.6, 6.6), (20.6, 3.4), (5, 3.4)], -open_ * .6),
            place([(5, 1), (20, 4), (16.5, 7), (5, 7)], open_), *(_feather(place([(4 - i * 2.4, 4)])[0], 96 + i * 9 + tilt, 9 + i % 2 * 3, 4) for i in range(5))]


def _perched(open_: float) -> list[list[Point]]:
    out = [_curve((36, 6), (23, 8), (13, 18), (7, 33), (8, 48), (20, 56), (32, 53), (42, 43), (45, 30), (43, 14))]
    out += [_feather((15 + i * 2, 42 + i), 119 - i * 4, 29 - i * 3, 6) for i in range(5)]  # tail and wing tips
    out += [_feather((10 - i * .4, 26 + i * 6), 124, 9, 4) for i in range(4)] + [_feather((43 - i * 2, 28 + i * 7), 74, 8, 4) for i in range(3)]
    return out + [_line((x, 50), (x + 1, 66), 2.6) for x in (25, 33)] + _head((34, 11), 9, open_)


def _wing(shoulder: Point, lift: float) -> list[list[Point]]:
    """`lift`: 90 is straight up, 0 is toward the tail and negative is down. The feathers open like fingers."""
    elbow = _toward(shoulder, 180 + lift * .8, 11)
    wrist = _toward(elbow, 180 + lift * 1.1, 10)
    out = [_line(shoulder, elbow, 9, 8), _line(elbow, wrist, 8, 5)]
    for i in range(9):
        t = i / 8
        at = (wrist[0] + (shoulder[0] - wrist[0]) * t, wrist[1] + (shoulder[1] - wrist[1]) * t)
        out.append(_feather(at, 180 + lift * (1.25 - 1.15 * t) + (4 - i) * 2 * (i < 4), 30 - 15 * t - 3 * (i == 0), 5.4 - t))
    return out


def _flying(beat: int, strike: bool) -> list[list[Point]]:
    lift = 64 if strike else 18 + 52 * cos(2 * pi * beat / FLIGHT)
    far = [[(104 - x, y) for x, y in points] for points in _wing((50, 34), lift * .9 + 6)] if lift > 12 else []  # the other one opens forward
    out = [_curve((20, 40), (32, 33), (46, 29), (60, 29), (64, 36), (56, 44), (44, 47), (32, 45)), *far, *_wing((48, 36), lift), *_head((60, 35), 24 if strike else 10, 12 if strike else 0)]
    out += [_feather((28, 40), 181 + (i - 2) * 7, 25 - abs(i - 2), 5) for i in range(5)]
    for x in (38, 44):
        foot = (x + 12, 56) if strike else (x - 7, 50)
        out += [_line((x, 43), foot, 2.6), *(_line(foot, (foot[0] + d, foot[1] + 4), 1.8) for d in (-2, 3))]
    return out


_CRACKS = (((8, 5), (11, 10), (8, 15), (12, 20), (9, 25)), ((16, 5), (13, 10), (17, 15), (14, 21), (17, 25)), ((3, 15), (8, 18), (13, 15), (20, 18)))


def _egg(cracks: int) -> list[Shape]:
    """The code. Each finding that gets in opens it a little more."""
    return [(_curve((11, -2), (2, 4), (-2, 16), (2, 27), (11, 31), (20, 27), (24, 16), (20, 4)), BLACK)] + [(_line(a, b, 2.2), GLOW) for path in _CRACKS[:cracks] for a, b in zip(path, path[1:])]


def _dots(shapes: list[Shape], scale: float) -> Dots:
    """Fills the shapes, each one over the previous ones."""
    grid: dict[tuple[int, int], str] = {}
    for points, colour in shapes:
        flat = [(x * scale, y * scale / 2) for x, y in points]
        for row in range(int(min(y for _, y in flat)) - 1, int(max(y for _, y in flat)) + 1):
            y, cuts = row + .5, []
            for i, (x2, y2) in enumerate(flat):
                x1, y1 = flat[i - 1]
                if (y1 <= y) != (y2 <= y):
                    cuts.append(x1 + (y - y1) * (x2 - x1) / (y2 - y1))
            cuts.sort()
            for a, b in zip(cuts[::2], cuts[1::2]):
                for x in range(round(a), round(b)):
                    grid[x, row] = colour
    return tuple((x, y, colour) for (x, y), colour in grid.items())


@lru_cache(maxsize=256)
def sprite(name: str, scale: float, flipped: bool = False) -> Dots:
    """`red:perch`, `blue:call`, `red:strike`, `blue:7` (a moment of the flight), `egg2`, `nest`. Flipped, it looks left."""
    team, _, pose = name.partition(":")
    if name == "nest":
        return _dots([(_line(_toward((21 + (i - 8) * 1.6, 7), 180 + (i * 37 % 50 - 25), 13), _toward((21 + (i - 8) * 1.6, 7), i * 37 % 50 - 25, 13), 2.4, 1.4), BLACK) for i in range(17)], scale)
    if not pose:
        return _dots(_egg(int(name[3:])), scale)
    still = pose in ("perch", "call")
    shapes = _perched(14 if pose == "call" else 0) if still else _flying(0 if pose == "strike" else int(pose), pose == "strike")
    wide, (x, y) = (PERCH_WIDE, (39.5, 9.5)) if still else (FLY_WIDE, (65, 37 if pose == "strike" else 34.5))
    drawn = {(a, b): colour for a, b, colour in _dots([([(wide - a, b) for a, b in points] if flipped else points, BLACK) for points in shapes], scale)}
    column, row = int((wide - x if flipped else x) * scale), int(y * scale / 2)
    for i in range(max(2, round(4 * scale))):  # at any size there is an eye
        drawn[column + i - (1 if flipped else 0), row] = EYES[team]
    return tuple((a, b, colour) for (a, b), colour in drawn.items())


@lru_cache(maxsize=8)
def backdrop(scale: float) -> tuple[tuple[str, ...], ...]:
    """The mist, the moon and the branch."""
    wide, high = round(WIDTH * scale), round(HEIGHT * scale / 2)
    rows = []
    for row in range(high):
        y, line = (row + .5) * 2 / scale, []
        for column in range(wide):
            x = (column + .5) / scale
            if (x - MOON_X) ** 2 + (y - MOON_Y) ** 2 <= MOON_R ** 2:
                spot = any((x - a) ** 2 + (y - b) ** 2 < r * r for a, b, r in ((64, 18, 6), (88, 24, 4), (92, 42, 5), (60, 38, 4)))
                line.append(MOON[min(3, int((y - MOON_Y + MOON_R) / MOON_R * 1.4) + spot)])
            else:
                shine = 1 - sqrt(((x - MOON_X) / 92) ** 2 + ((y - 38) / 66) ** 2)
                line.append(SKY[max(0, min(5, int(shine * 9)))])
        rows.append(line)
    steps = [(x, 67 + sin(x / 19) * 1.3) for x in range(-4, 160, 6)]
    wood: list[Shape] = [(_line((a[0] - 1, a[1]), (b[0] + 1, b[1]), 5), BLACK) for a, b in zip(steps, steps[1:])]
    wood += [(_line((x, 67), _toward((x, 67), angle, long), 2.4, 1), BLACK) for x, angle, long in ((5, -75, 17), (9, -50, 10), (147, -105, 17), (141, -130, 10), (47, 60, 10), (109, 120, 10))]
    for x, y, colour in _dots(wood, scale):
        if 0 <= x < wide and 0 <= y < high:
            rows[y][x] = colour
    return tuple(map(tuple, rows))
