"""Two small crows, pixel by pixel. Two pixels fit in each character, one above the other, and the rest is the terminal itself."""

from __future__ import annotations

WIDTH, HEIGHT, WIDE = 26, 8, 11  # of the scene, and of a crow
BODY, BEAK = "#414859", "#868ea1"  # black would disappear on a dark terminal
EYES = {"red": "#ff3b43", "blue": "#58bcf7"}

# They look right. `#` is the body, `=` the beak, `o` the eye.
POSES = {
    "stand": ("......###..", ".....##o#==", "....#####..", "..#######..", "#########..", "##..####...", ".....#.#..."),
    "blink": ("......###..", ".....######", "....#####..", "..#######..", "#########..", "##..####...", ".....#.#..."),
    "step": ("......###..", ".....##o#==", "....#####..", "..#######..", "#########..", "##..####...", "....#...#.."),
    "bow": ("...........", "......###..", "....###o#==", "..#######..", "#########..", "##..####...", ".....#.#..."),
    "peck": ("...........", "...........", "...####....", ".########..", "########o#.", "##..#####==", ".....#.#..="),
    "flap": ("..##..###..", "..###.#o#==", "...######..", "..#######..", ".########..", "##..####...", "..........."),
    "shades": ("......###..", ".....#oooo=", "....#####..", "..#######..", "#########..", "##..####...", ".....#.#..."),
}
POSES["blink"] = (POSES["blink"][0], ".....####==", *POSES["blink"][2:])


def sprite(team: str, pose: str) -> list[tuple[int, int, str]]:
    """The pixels of a crow. Red looks right and blue looks left, so they face each other."""
    colours = {"#": BODY, "=": BEAK, "o": EYES[team]}
    return [(WIDE - 1 - x if team == "blue" else x, y, colours[c]) for y, row in enumerate(POSES[pose]) for x, c in enumerate(row) if c != "."]
