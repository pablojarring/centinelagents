import io
import os
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest
from rich.cells import cell_len
from typer.testing import CliRunner

from centinelagents import cli
from centinelagents.crows import art, session, stage, terminal
from centinelagents.crows.story import Duel, Step, Story, clean, finished, started, tell
from centinelagents.swarm.graph import audit
from centinelagents.swarm.models import CodeFinding, Edit, Rejected, SourceFile
from centinelagents.swarm.rules import scan_file

CODE = '''import hashlib
import sqlite3

from flask import render_template_string, request


def find(name):
    return sqlite3.connect("x").execute("SELECT * FROM u WHERE n = '" + name + "'")


def store(password):
    return hashlib.md5(password.encode()).hexdigest()


def hello():
    return render_template_string("Hello " + request.args["name"])
'''


def finding(id="a", **more):
    data = {"id": id, "rule": "INJ-SQL", "agents": ["x"], "title": "SQL query", "severity": "HIGH", "file": "app.py", "line": 3, "snippet": "x", "explanation": "why", "source": "rule", "priority": "P1"}
    return CodeFinding(**(data | more))


def state(**more):
    return {"files": {"app.py": None}, "findings": [], "edits": [], "rejected": [], "cves": [], "controls": [], "patch": ""} | more


@pytest.fixture
def project(tmp_path, monkeypatch):
    (tmp_path / "shop").mkdir()
    (tmp_path / "shop/app.py").write_text(CODE)
    monkeypatch.chdir(tmp_path / "shop")
    monkeypatch.delenv("CENTINEL_MODEL", raising=False)
    return tmp_path / "shop"


def test_centinel_alone_checks_the_folder_where_you_are(project):
    result = CliRunner().invoke(cli.app, [])
    assert result.exit_code == 1  # it found something urgent, and in a pipe that has to be noticed
    assert "in 1 file" in result.output
    assert "\x1b[?" not in result.output and "▀" not in result.output  # no ravens without a person looking
    assert (project / "reports/audit/report.md").exists()
    assert (project / "app.py").read_text() == CODE


def test_it_does_not_start_reading_the_whole_home_folder(project, monkeypatch):
    monkeypatch.setenv("HOME", str(project))
    result = CliRunner().invoke(cli.app, [])
    assert result.exit_code == 2 and "is not a project" in result.output
    assert not (project / "reports").exists()


def test_the_other_commands_still_work(project):
    result = CliRunner().invoke(cli.app, ["--help"])
    assert result.exit_code == 0 and "audit" in result.output
    assert CliRunner().invoke(cli.app, ["audit", ".", "--fail-on", "never"]).exit_code == 0


def test_each_throw_is_something_that_the_audit_found():
    story = tell(state(
        findings=[finding("a"), finding("b", line=9), finding("c", file="tests/t.py", in_test=True), finding("d", rule="PQC-KEY", title="RSA", priority="P3"), finding("e", rule="SEC-KEY", title="Key", priority="P2")],
        edits=[Edit(finding_id="e", file="app.py", old="x", new="y", explanation="")],
        rejected=[Rejected(what="Path", where="z.py:1", reason="refuted by the skeptic: it is fixed"), Rejected(what="file", where="big.js", reason="larger than 400 KB")],
    ), "shop")
    assert [(d.outcome, d.times) for d in story.duels] == [("open", 2), ("patched", 1), ("open", 1), ("dud", 1)]
    assert (story.open, story.patched, story.duds) == (3, 1, 1)
    *_, last = stage.perform(story)
    assert last.score == (3, 1, 1)


def test_many_findings_are_counted_even_if_they_are_not_all_shown():
    found = [finding(str(i), rule=f"R-{i}") for i in range(30)]
    story = tell(state(findings=found + [finding("z", rule="Z", priority="P4")], edits=[Edit(finding_id="z", file="app.py", old="x", new="y", explanation="")]), "shop")
    assert len(story.duels) == 7 and story.duels[-1].outcome == "patched"
    assert (story.open, story.patched) == (30, 1)


def test_it_never_says_that_the_code_is_secure():
    end = Story("shop", 1, unknown=3).ending()
    assert end.team == "" and "not proof" in end.text and "3 controls could not be assessed" in end.text
    assert Story("shop", 1, patched=1, open=1).ending().team == "red"


def test_names_from_the_code_cannot_give_orders_to_the_terminal():
    evil = "a\x1b]0;owned\x07\x1b[2Jb\u202e\u200b\r\nc" + "x" * 500
    assert not re.search(r"[\x00-\x1f\x7f-\x9f\u200b\u202e]", clean(evil)) and len(clean(evil)) == 120
    story = tell(state(findings=[finding(title=evil, file=evil, remediation=evil)]), evil)
    out = io.StringIO()
    screen = terminal.Terminal(out, (100, 40), True)
    for frame in stage.perform(story):
        screen.draw(frame)
    assert "owned\x07" not in out.getvalue() and "\x1b[2J" not in out.getvalue() and "\u202e" not in out.getvalue()


@pytest.mark.parametrize("size", [(62, 24), (80, 24), (110, 42), (200, 60)])
def test_every_frame_fits_in_its_place(size):
    story = Story("shop", 2, [Duel(o, "r" * 200, "漢" * 200, 3) for o in ("open", "patched", "dud")], 9, 9, 9)
    screen = terminal.Terminal(io.StringIO(), size, False, ("漢" * 200, "y" * 200))
    busy = [stage.prowl(t / 3) for t in range(20)]
    for frame in busy:
        frame.log = [Step("red", "recon", "漢" * n, "x" * 90, running=n % 3 == 0) for n in range(40)]
    heights = set()
    for frame in [*list(stage.perform(story))[::5], *busy]:
        lines = [re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", line) for line in screen.lines(frame, "ctrl+c to skip")]
        heights.add(len(lines))
        assert all(cell_len(line) <= size[0] for line in lines)
    assert len(heights) == 1 and heights.pop() < size[1]


def test_the_agents_that_are_working_are_never_pushed_out_of_the_screen():
    screen = terminal.Terminal(io.StringIO(), (100, 30), True)
    frame = stage.prowl(1)
    frame.log = [Step("red", "slow", "still here", running=True), *(Step("blue", "quick", str(n)) for n in range(50))]
    shown = "\n".join(screen.lines(frame))
    assert "still here" in shown and "49" in shown and " 3" + "\n" not in shown


def test_everything_that_is_drawn_has_a_colour():
    names = ["nest", *(f"egg{i}" for i in range(4)), *(f"{team}:{pose}" for team in ("red", "blue") for pose in ("perch", "call", "strike", *range(art.FLIGHT)))]
    for name in names:
        for flipped in (False, True):
            dots = art.sprite(name, 1, flipped)
            assert len(dots) > 100 and all(re.fullmatch("#[0-9a-f]{6}", colour) for _, _, colour in dots)


@pytest.mark.parametrize("size", [(62, 24), (110, 42)])
def test_the_ravens_are_black_and_only_the_eye_has_colour(size):
    scale = terminal.Terminal(io.StringIO(), size, True).scale
    for team in ("red", "blue"):
        for pose in ("perch", "call", "strike", *range(art.FLIGHT)):
            for flipped in (False, True):
                assert {colour for _, _, colour in art.sprite(f"{team}:{pose}", scale, flipped)} == {art.BLACK, art.EYES[team]}


@pytest.mark.parametrize("size", [(80, 24), (110, 42), (200, 60)])
def test_the_picture_stays_small(size):
    screen = terminal.Terminal(io.StringIO(), size, True)
    assert screen.rows <= size[1] / 3 and screen.rows <= 10 and screen.room >= screen.rows


@pytest.mark.parametrize("dots, letter", [("aaaa", " "), ("abab", "▌"), ("aabb", "▀"), ("abba", "▚"), ("abbb", "▘")])
def test_four_dots_in_each_character(dots, letter):
    front, back, drawn = terminal._cell(tuple({"a": "#000000", "b": "#ffffff"}[d] for d in dots))
    opposite = {"▌": "▐", "▀": "▄", "▚": "▞", "▘": "▟"}
    assert drawn == letter or (drawn == opposite.get(letter) and front == "#ffffff")


def test_the_egg_cracks_as_much_as_what_stays_open():
    def light(opened):
        *_, last = stage.perform(Story("x", 1, [Duel("open", "a", "b")] * opened, open=opened))
        return sum(colour == art.GLOW for row in terminal.paint(last) for colour in row)

    levels = [light(n) for n in range(4)]
    assert levels[0] == 0 < levels[1] < levels[2] < levels[3]


def test_blue_meets_red_in_the_air_and_only_an_open_finding_reaches_the_egg():
    for outcome in ("open", "patched", "dud"):
        story = Story("x", 1, [Duel(outcome, "a", "b")], open=int(outcome == "open"), patched=int(outcome == "patched"), duds=int(outcome == "dud"))
        flying = [{f.name.split(":")[0] for f in frame.figures if f.name.split(":")[-1].isdigit()} for frame in stage.perform(story)]
        assert ({"red", "blue"} in flying) is (outcome != "dud")
        assert any(frame.flash for frame in stage.perform(story)) is (outcome == "open")
        *_, last = stage.perform(story)
        assert last.figures[0].name == ("egg1" if outcome == "open" else "egg0")


def test_it_only_redraws_what_changed():
    out = io.StringIO()
    screen = terminal.Terminal(out, (90, 40), True)
    frame = stage.prowl(0)
    screen.draw(frame)
    size = len(out.getvalue())
    screen.draw(frame)
    assert len(out.getvalue()) - size < 60


@pytest.mark.parametrize("name, value", [("CI", "1"), ("NO_COLOR", "1"), ("TERM", "dumb"), ("CENTINEL_PLAIN", "1"), (None, None)])
def test_when_the_ravens_come_out(monkeypatch, name, value):
    for other in ("CI", "NO_COLOR", "CENTINEL_PLAIN"):
        monkeypatch.delenv(other, raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(terminal.shutil, "get_terminal_size", lambda: os.terminal_size((100, 40)))
    if name:
        monkeypatch.setenv(name, value)
    screen = SimpleNamespace(isatty=lambda: True, encoding="utf-8")
    assert terminal.possible(screen) is (name is None)
    assert not terminal.possible(SimpleNamespace(isatty=lambda: False, encoding="utf-8"))
    monkeypatch.setattr(terminal.shutil, "get_terminal_size", lambda: os.terminal_size((50, 40)))
    assert not terminal.possible(screen)


def test_the_same_audit_with_and_without_somebody_watching(project):
    seen = []
    watched, alone = audit(project, offline=True, watch=seen.append), audit(project, offline=True)
    assert [f.id for f in watched["findings"]] == [f.id for f in alone["findings"]] != []
    begun = {e["id"]: started(e["name"], e["input"]) for e in seen if "input" in e}
    ended = [finished(begun.pop(e["id"]), e["name"], e["result"]) for e in seen if "result" in e]
    assert not begun and ended[0] == Step("red", "recon", "reading the project", "1 file") and len(ended) > 5


def test_each_agent_says_what_it_was_given_and_what_came_out():
    batch = [finding("a", title="SQL\x1b[2J query"), finding("b")]
    reader = started("specialist", {"shard": SimpleNamespace(agent="injection", label="src/api.py:1-90")})
    assert (reader.label, reader.text, reader.running) == ("injection", "reading src/api.py:1-90", True)
    assert started("investigator", {"lead": SimpleNamespace(title="Who owns each order")}).text == "Who owns each order"
    skeptic = started("skeptic", {"batch": batch})
    assert skeptic.team == "blue" and "\x1b" not in skeptic.text and skeptic.text.endswith("app.py:3 and 1 more")
    assert finished(skeptic, "skeptic", {"verdicts": [("a", "refuted", "r"), ("b", "confirmed", "r")]}).more == "1 refuted of 2"
    assert finished(reader, "specialist", {"raw": batch}).more == "2 signals"
    assert finished(reader, "specialist", {"gaps": ["it could not"]}).more == "not completed"  # a failure is not shown as done
    assert started("something new", {}).label == "something new"


def test_an_error_of_the_audit_is_not_hidden_and_the_cursor_returns(monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)

    def fail(_):
        raise ValueError("no model")

    with pytest.raises(ValueError, match="no model"):
        terminal.watch(fail, None)
    assert out.getvalue().endswith("\x1b[?25h\n")


def test_the_questions_after_the_fight(monkeypatch, capsys, tmp_path):
    answers = iter(["1", "99", "more", "patch", "again"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    found = state(findings=[finding(remediation="use parameters\x1b[2J")], patch="--- a\n+evil\x1b[2J\n")
    assert session.talk(found, "shop", tmp_path) is True
    out = capsys.readouterr().out
    assert "Fix: use parameters" in out and "git apply" in out and "+evil·[2J" in out

    def leave(_):
        raise EOFError

    monkeypatch.setattr("builtins.input", leave)
    assert session.talk(found, "shop", tmp_path) is False


@pytest.mark.skipif(sys.platform == "win32", reason="pseudo-terminals")
def test_in_a_real_terminal(project):
    import pty

    parent, child = pty.openpty()
    subprocess.run(["stty", "rows", "40", "cols", "100"], stdin=child, check=True)
    env = {k: v for k, v in os.environ.items() if k not in {"CI", "NO_COLOR", "CENTINEL_PLAIN"}} | {"TERM": "xterm-256color", "PYTHONUTF8": "1"}
    with subprocess.Popen([sys.executable, "-c", "from centinelagents.cli import app; from centinelagents.crows import terminal; terminal.FPS = 300; app(['audit', '.', '--offline'])"], stdin=child, stdout=child, stderr=child, env=env) as run:
        os.close(child)
        seen = b""
        while True:
            try:
                data = os.read(parent, 65536)
            except OSError:
                break
            if not data:
                break
            seen += data
    os.close(parent)
    text = seen.decode("utf-8", "replace")
    assert run.returncode == 1
    assert "▀" in text and "checking every file" in text and "SQL query" in text and text.rindex("\x1b[?25h") > text.rindex(" open")
    assert "Results:" in text[text.rindex("\x1b[?25h"):]


@pytest.mark.parametrize("call, found", [
    ('"SELECT * FROM o WHERE c = \'" + name + "\'"', True), ('"SELECT * FROM o WHERE c = \'" + name + "\' LIMIT 1"', True), ('"SELECT 1 " + "FROM o"', False), ('"SELECT * FROM o WHERE c = ?", (name,)', False),
])
def test_sql_that_goes_on_after_the_value(call, found):
    text = f'import sqlite3\n\n\ndef f(name):\n    return sqlite3.connect("x").execute({call})\n'
    assert ("INJ-SQL" in {f.rule for f in scan_file(SourceFile(path="a.py", lang="python", text=text))}) is found
