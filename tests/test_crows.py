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
from centinelagents.crows.story import Duel, Story, clean, narrate, tell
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
    assert "\x1b[?" not in result.output and "▀" not in result.output  # no crows without a person looking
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
    assert [(d.weapon, d.outcome, d.times) for d in story.duels] == [("bomb", "open", 2), ("key", "patched", 1), ("atom", "open", 1), ("bomb", "dud", 1)]
    assert (story.open, story.patched, story.duds) == (3, 1, 1)
    *_, last = stage.perform(story)
    assert last.score == (3, 1, 1)


def test_many_findings_are_counted_even_if_they_are_not_all_shown():
    found = [finding(str(i), rule=f"R-{i}") for i in range(30)]
    story = tell(state(findings=found + [finding("z", rule="Z", priority="P4")], edits=[Edit(finding_id="z", file="app.py", old="x", new="y", explanation="")]), "shop")
    assert len(story.duels) == 7 and story.duels[-1].outcome == "patched"
    assert (story.open, story.patched) == (30, 1)


def test_it_never_says_that_the_code_is_secure():
    winner, line = Story("shop", 1, unknown=3).ending()
    assert winner == "draw" and "not proof" in line and "3 controls could not be assessed" in line
    assert Story("shop", 1, patched=1, open=1).ending()[0] == "red"


def test_names_from_the_code_cannot_give_orders_to_the_terminal():
    evil = "a\x1b]0;owned\x07\x1b[2Jb\u202e\u200b\r\nc" + "x" * 500
    assert not re.search(r"[\x00-\x1f\x7f-\x9f\u200b\u202e]", clean(evil)) and len(clean(evil)) == 120
    story = tell(state(findings=[finding(title=evil, file=evil, remediation=evil)]), evil)
    out = io.StringIO()
    screen = terminal.Terminal(out, 100, True)
    for frame in stage.perform(story):
        screen.draw(frame)
    assert "owned\x07" not in out.getvalue() and "\x1b[2J" not in out.getvalue() and "\u202e" not in out.getvalue()


def test_every_frame_fits_in_its_place():
    story = Story("shop", 2, [Duel(w, o, "r" * 200, "漢" * 200, 3) for w in ("bomb", "key", "atom", "parcel") for o in ("open", "patched", "dud")], 9, 9, 9)
    screen = terminal.Terminal(io.StringIO(), 80, False)
    heights = set()
    for frame in [*stage.perform(story), *(stage.prowl(t / 5, "a", "b") for t in range(60))]:
        lines = [re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", line) for line in screen.lines(frame, "ctrl+c to skip")]
        heights.add(len(lines))
        assert all(cell_len(line) <= 80 for line in lines)
    assert heights == {16}


def test_the_drawings_have_no_holes_in_their_rows():
    for name in [*art.THINGS, *(f"nest{i}" for i in range(4)), *(f"{team}{soot}:{pose}" for team in ("red", "blue") for soot in ("", ":soot") for pose in art.CROW)]:
        rows = art.sprite(name)
        assert len({len(row) for row in rows}) == 1 and any(any(row) for row in rows)
    letters = set("".join([*art.CROW.values(), *art.THINGS.values(), *art.NESTS])) - set(".\n")
    assert letters <= set(art.COLOURS) | set("hcxz")


def test_it_only_redraws_what_changed():
    out = io.StringIO()
    screen = terminal.Terminal(out, 90, True)
    frame = stage.prowl(0, "a", "b")
    screen.draw(frame)
    size = len(out.getvalue())
    screen.draw(frame)
    assert len(out.getvalue()) - size < 60


@pytest.mark.parametrize("name, value", [("CI", "1"), ("NO_COLOR", "1"), ("TERM", "dumb"), ("CENTINEL_PLAIN", "1"), (None, None)])
def test_when_the_crows_come_out(monkeypatch, name, value):
    for other in ("CI", "NO_COLOR", "CENTINEL_PLAIN"):
        monkeypatch.delenv(other, raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setattr(terminal.shutil, "get_terminal_size", lambda: os.terminal_size((100, 40)))
    if name:
        monkeypatch.setenv(name, value)
    screen = SimpleNamespace(isatty=lambda: True, encoding="utf-8")
    assert terminal.possible(screen) is (name is None)
    assert not terminal.possible(SimpleNamespace(isatty=lambda: False, encoding="utf-8"))
    monkeypatch.setattr(terminal.shutil, "get_terminal_size", lambda: os.terminal_size((60, 40)))
    assert not terminal.possible(screen)


def test_the_same_audit_with_and_without_somebody_watching(project):
    seen = []
    watched, alone = audit(project, offline=True, watch=lambda node, update: seen.append(narrate(node, update))), audit(project, offline=True)
    assert [f.id for f in watched["findings"]] == [f.id for f in alone["findings"]] != []
    assert ("red", "mapped the project: 1 file") in seen and len(seen) > 5


def test_an_error_of_the_audit_is_not_hidden_and_the_cursor_returns(monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)

    def fail(_):
        raise ValueError("no model")

    with pytest.raises(ValueError, match="no model"):
        terminal.watch(fail, None, "hello")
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
    assert "▀" in text and "IT GOT IN" in text and text.rindex("\x1b[?25h") > text.rindex("IT GOT IN")
    assert "Results:" in text[text.rindex("\x1b[?25h"):]


@pytest.mark.parametrize("call, found", [
    ('"SELECT * FROM o WHERE c = \'" + name + "\'"', True), ('"SELECT * FROM o WHERE c = \'" + name + "\' LIMIT 1"', True), ('"SELECT 1 " + "FROM o"', False), ('"SELECT * FROM o WHERE c = ?", (name,)', False),
])
def test_sql_that_goes_on_after_the_value(call, found):
    text = f'import sqlite3\n\n\ndef f(name):\n    return sqlite3.connect("x").execute({call})\n'
    assert ("INJ-SQL" in {f.rule for f in scan_file(SourceFile(path="a.py", lang="python", text=text))}) is found
