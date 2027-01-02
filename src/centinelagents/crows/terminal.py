"""Draws the frames in the terminal, in the middle of the text: each character is two pixels, one above the other."""

from __future__ import annotations

import contextlib
import io
import os
import queue
import shutil
import sys
import textwrap
import threading
import time
from collections.abc import Callable
from functools import lru_cache
from itertools import zip_longest

from rich.cells import cell_len, set_cell_size

from .. import __version__
from .art import EYES, HEIGHT, INK, WIDTH, sprite
from .stage import FPS, HOME, Frame, idle, perform
from .story import Step, Story, finished, started

_END = "\x1b[0m"
NAMES = 15  # room for the name of each agent


def paint(frame: Frame) -> list[list[str]]:
    """The colour of each pixel. Empty is the background of the terminal."""
    picture = [[""] * WIDTH for _ in range(HEIGHT)]
    for crow in frame.crows:
        for x, y, colour in sprite(crow.team, crow.pose, crow.gone):
            picture[y][x + HOME[crow.team]] = colour
    return picture


def _cut(text: str, width: int) -> str:
    """To the cells that it takes on the screen: some letters take two, and a line that wraps would break the picture."""
    return text if cell_len(text) <= width else set_cell_size(text, max(0, width - 1)).rstrip() + "…"


class Terminal:
    def __init__(self, out=None, size: tuple[int, int] | None = None, full_colour: bool | None = None, about: tuple[str, ...] = ()):
        self.about = about  # beside the crows
        self.out = out or sys.stdout
        self.columns, lines = size or shutil.get_terminal_size()
        self.room = min(18, lines - HEIGHT // 2 - 5)  # lines for what the agents do
        self.full = full_colour if full_colour is not None else os.getenv("COLORTERM", "") in {"truecolor", "24bit"} or "WT_SESSION" in os.environ
        self.shown: list[str] = []
        self.code = lru_cache(maxsize=None)(self._code)

    def _code(self, colour: str, back: bool = False) -> str:
        if colour == INK:
            return ""
        r, g, b = rgb = [int(colour[i:i + 2], 16) for i in (1, 3, 5)]
        kind = 48 if back else 38
        if self.full:
            return f"\x1b[{kind};2;{r};{g};{b}m"
        levels = (0, 95, 135, 175, 215, 255)
        cube = [min(range(6), key=lambda i, v=v: abs(levels[i] - v)) for v in rgb]
        grey = max(0, min(23, round((sum(rgb) / 3 - 8) / 10)))
        far = [sum((a - b) ** 2 for a, b in zip(rgb, other)) for other in ([levels[i] for i in cube], [8 + 10 * grey] * 3)]
        return f"\x1b[{kind};5;{16 + 36 * cube[0] + 6 * cube[1] + cube[2] if far[0] <= far[1] else 232 + grey}m"

    def scene(self, frame: Frame) -> list[str]:
        picture, out = paint(frame), []
        for upper, lower in zip(picture[::2], picture[1::2]):
            line = "  "
            for above, below in zip(upper, lower):
                if not above and not below:
                    line += " "
                elif above and below and above != below:  # the ink has no number, so it can only be the letter and not what is behind
                    letter, behind, half = (below, above, "▄") if below == INK else (above, below, "▀")
                    line += f"{self.code(letter)}{self.code(behind, True)}{half}{_END}"
                else:
                    line += f"{self.code(above or below)}{'█' if above == below else '▀' if above else '▄'}{_END}"
            out.append(line)
        return out

    def _step(self, step: Step, beat: int) -> str:
        colour = self.code(EYES[step.team]) if step.team else ""
        mark = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[beat % 10] if step.running else "●"
        room = self.columns - NAMES - 6
        text = _cut(step.text, room)
        more = _cut(step.more, room - cell_len(text) - 2) if step.more and room - cell_len(text) > 12 else ""
        return f"  {colour}{mark}{_END} {step.label:<{NAMES}} {text}" + (f"  \x1b[2m{more}{_END}" if more else "")

    def lines(self, frame: Frame, hint: str = "") -> list[str]:
        self.beat = getattr(self, "beat", 0) + 1
        # When there are more than fit, the ones that are running stay and the oldest leave.
        log = sorted(frame.log, key=lambda step: step.running)[-self.room:]
        steps = [self._step(step, self.beat // 2) for step in log]
        found, patched, duds = frame.score
        score = [f"{self.code(EYES['red'])}{found} open{_END}", f"{self.code(EYES['blue'])}{patched} patched{_END}", f"{duds} refuted"]
        room = self.columns - WIDTH - 4
        if cell_len(f"{found} open  {patched} patched  {duds} refuted") > room:
            score.pop()
        about = [_cut(line, room) for text in self.about for line in textwrap.wrap(text, room)][:HEIGHT // 2 - 4]
        said = ["", "\x1b[1mcentinel\x1b[0m " + __version__, *(f"\x1b[2m{line}{_END}" for line in about), "", "  ".join(score) if any(frame.score) else ""]
        scene = [f"{line}  {text}" for line, text in zip_longest(self.scene(frame), said, fillvalue="")]
        return [*scene, "", *steps, *[""] * (self.room - len(steps)), "", f"  \x1b[2m{hint}{_END}" if hint else ""]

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
    return "utf" in (getattr(out, "encoding", "") or "").lower() and size.columns >= 70 and size.lines >= 24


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


def watch(work: Callable[[Callable], dict], tell: Callable[[dict], Story], about: tuple[str, ...] = ()) -> dict:
    """Runs the audit showing what each agent does, and then the results one by one. Returns what `work` returned."""
    news: queue.SimpleQueue = queue.SimpleQueue()
    result: dict = {}

    def run() -> None:
        try:
            result["state"] = work(news.put)
        except BaseException as exc:  # it is raised again in the main thread
            result["error"] = exc

    thread, noise_ = threading.Thread(target=run, daemon=True), io.StringIO()  # a warning of some library would break the picture: it is kept for the end
    with Terminal(about=about) as screen, contextlib.redirect_stderr(noise_):
        thread.start()
        steps: dict[str, Step] = {}
        start, frames = time.monotonic(), 0
        while thread.is_alive() or not news.empty():
            # One piece of news in each frame: without a model everything happens in an instant, and nobody could read it.
            if not news.empty() and (frames % 2 == 0 or news.qsize() > 30):
                event = news.get()
                if "input" in event:
                    steps[event["id"]] = started(event["name"], event["input"])
                elif event["id"] in steps:
                    steps[event["id"]] = finished(steps[event["id"]], event["name"], event.get("result") or {})
            frame = idle(time.monotonic() - start)
            frame.log = list(steps.values())
            screen.draw(frame, "ctrl+c to stop")
            frames += 1
            time.sleep(1 / FPS)
        thread.join()
        if "error" not in result:
            _play(screen, tell(result["state"]))
    sys.stderr.write(noise_.getvalue())
    if "error" in result:
        raise result["error"]
    return result["state"]


def replay(story: Story) -> None:
    with Terminal() as screen:
        _play(screen, story)
