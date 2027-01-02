"""Draws the frames in the terminal, in the middle of the text: each character is two pixels, one above the other."""

from __future__ import annotations

import contextlib
import io
import os
import queue
import shutil
import sys
import threading
import time
import unicodedata
from collections.abc import Callable
from functools import lru_cache

from .art import HEIGHT, WIDTH, sprite
from .stage import FPS, Frame, perform, prowl
from .story import Story, narrate

_END = "\x1b[0m"


def paint(frame: Frame) -> list[list[str | None]]:
    """The pixels of the stage. None is the background of the terminal."""
    picture: list[list[str | None]] = [[None] * WIDTH for _ in range(HEIGHT)]
    for name, left, feet, flipped in frame.figures:
        rows = sprite(name)
        for y, row in enumerate(rows, feet - len(rows)):
            for x, colour in enumerate(reversed(row) if flipped else row, left):
                if colour and 0 <= x < WIDTH and 0 <= y < HEIGHT:
                    picture[y][x] = colour
    return picture


def shout_at(frame: Frame) -> tuple[int, str]:
    where, text = frame.shout or (0, "")
    return max(0, min(WIDTH - len(text), where - len(text) // 2)), text


def _cut(text: str, width: int) -> str:
    """To the cells that it takes on the screen: some letters take two, and a line that wraps would break the picture."""
    used = 0
    for i, c in enumerate(text):
        used += 2 if unicodedata.east_asian_width(c) in "WF" else 1
        if used > width:
            return text[:max(0, i - 2)] + "…"
    return text


class Terminal:
    def __init__(self, out=None, columns: int | None = None, full_colour: bool | None = None):
        self.out = out or sys.stdout
        self.columns = columns or shutil.get_terminal_size().columns
        self.full = full_colour if full_colour is not None else os.getenv("COLORTERM", "") in {"truecolor", "24bit"} or "WT_SESSION" in os.environ
        self.shown: list[str] = []
        self.code = lru_cache(maxsize=None)(self._code)

    def _code(self, colour: str, back: bool = False) -> str:
        r, g, b = (int(colour[i:i + 2], 16) for i in (1, 3, 5))
        kind = 48 if back else 38
        return f"\x1b[{kind};2;{r};{g};{b}m" if self.full else f"\x1b[{kind};5;{16 + 36 * round(r / 51) + 6 * round(g / 51) + round(b / 51)}m"

    def lines(self, frame: Frame, hint: str = "") -> list[str]:
        picture, out = paint(frame), []
        for y in range(0, HEIGHT, 2):
            line = ["  "]
            for top, bottom in zip(picture[y], picture[y + 1]):
                if not top and not bottom:
                    line.append(" ")
                elif not bottom or top == bottom:
                    line.append(self.code(top) + ("█" if bottom else "▀") + _END)
                elif not top:
                    line.append(self.code(bottom) + "▄" + _END)
                else:
                    line.append(self.code(top) + self.code(bottom, True) + "▀" + _END)
            out.append("".join(line).rstrip())
        start, text = shout_at(frame)
        out.insert(0, f"  {' ' * start}\x1b[1m{text}{_END}" if text else "")
        red, blue, room = self.code("#e5484d"), self.code("#4c8dff"), self.columns - 11
        got_in, patched, duds = frame.score
        score = f"  {red}{got_in} in{_END} · {blue}{patched} patched{_END} · {duds} duds" if any(frame.score) else ""
        return [*out, "", f"  {red}● red{_END}   {_cut(frame.red, room)}", f"  {blue}● blue{_END}  {_cut(frame.blue, room)}", "", score + (f"{'   ' if score else '  '}\x1b[2m{hint}{_END}" if hint else "")]

    def draw(self, frame: Frame, hint: str = "ctrl+c to skip") -> None:
        lines = self.lines(frame, hint)
        if not self.shown:
            self.out.write("\n" * len(lines))
            self.shown = [""] * len(lines)
        # It goes up to the first line of the picture and writes again only the lines that changed.
        text = [f"\x1b[{len(lines)}A"] + [(f"\r{line}\x1b[K" if line != old else "") + "\n" for line, old in zip(lines, self.shown)]
        self.shown = lines
        self.out.write("\x1b[?2026h" + "".join(text) + "\r\x1b[?2026l")  # the marks: terminals that know them show it all at once
        self.out.flush()

    def __enter__(self) -> Terminal:
        self.out.write("\x1b[?25l")
        return self

    def __exit__(self, *_) -> None:
        self.out.write(_END + "\x1b[?25h\n")
        self.out.flush()


def possible(out=None) -> bool:
    """Only for a person who is looking: never in a pipe, a CI log or a terminal without colour."""
    out = out or sys.stdout
    if os.getenv("CI") or os.getenv("NO_COLOR") or os.getenv("CENTINEL_PLAIN") or os.getenv("TERM", "dumb") == "dumb" or not out.isatty():
        return False
    size = shutil.get_terminal_size()
    return "utf" in (getattr(out, "encoding", "") or "").lower() and size.columns >= WIDTH + 4 and size.lines >= 20


def _play(screen: Terminal, story: Story) -> None:
    start, last = time.monotonic(), None
    with contextlib.suppress(KeyboardInterrupt):
        for i, frame in enumerate(perform(story)):
            last = frame
            if (wait := start + i / FPS - time.monotonic()) < -1 / FPS:
                continue  # a slow terminal skips frames instead of making everything longer
            time.sleep(max(0, wait))
            screen.draw(frame)
        screen.draw(last, "")
        return
    *_, last = perform(story)  # skipped: straight to the result
    screen.draw(last, "")




def watch(work: Callable[[Callable], dict], tell: Callable[[dict], Story], greeting: str) -> dict:
    """Runs the audit while the crows prowl, and then the fight with its result. Returns what `work` returned."""
    news: queue.SimpleQueue = queue.SimpleQueue()
    result: dict = {}

    def run() -> None:
        try:
            result["state"] = work(lambda node, update: news.put(narrate(node, update)))
        except BaseException as exc:  # it is raised again in the main thread
            result["error"] = exc

    thread, noise = threading.Thread(target=run, daemon=True), io.StringIO()  # a warning of some library would break the picture: it is kept for the end
    with Terminal() as screen, contextlib.redirect_stderr(noise):
        thread.start()
        said, start = {"red": "Let me find a way in…", "blue": greeting}, time.monotonic()
        while thread.is_alive() or time.monotonic() - start < 1.2:
            while not news.empty():
                team, text = news.get()
                said[team] = text[:1].upper() + text[1:]
            screen.draw(prowl(time.monotonic() - start, said["red"], said["blue"]), "ctrl+c to stop")
            time.sleep(1 / FPS)
        thread.join()
        if "error" not in result:
            _play(screen, tell(result["state"]))
    sys.stderr.write(noise.getvalue())
    if "error" in result:
        raise result["error"]
    return result["state"]


def replay(story: Story) -> None:
    with Terminal() as screen:
        _play(screen, story)
