import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

import centinelagents.swarm.graph as swarm
from centinelagents.cli import app
from centinelagents.host import HostLLM
from centinelagents.swarm.inventory import collect

ROOT = Path(__file__).parent.parent
CODE = '''from flask import request

API_TOKEN = "Zx81kQpLm92TtBvv"


def order(db):
    return db.get(request.args["id"])


def search(db, name):
    query = f"SELECT * FROM t WHERE name = '{name}'"
    # The values are
    # joined above and
    # used below.
    return db.execute(query)
'''
FINDING = dict(title="Order without owner check", severity="HIGH", confidence="high", cwe="CWE-639", file="shop.py", line=7,
               evidence='return db.get(request.args["id"])', explanation="x", remediation="y", algorithm="", usage="undetermined")
SQL = FINDING | dict(title="SQL again", cwe="CWE-89", line=11, evidence="query = f\"SELECT * FROM t WHERE name = '{name}'\"")
FAKE = FINDING | dict(title="Made up", evidence="os.system(cmd)")


@pytest.fixture
def shop(tmp_path, monkeypatch):
    monkeypatch.delenv("CENTINEL_MODEL", raising=False)
    monkeypatch.setattr(swarm.shutil, "which", lambda name: None)
    root = tmp_path / "shop"
    root.mkdir()
    (root / "shop.py").write_text(CODE)
    return root


def run(root, *options):
    return CliRunner().invoke(app, ["audit", str(root), "--agent", "--offline", "--fail-on", "never", "--out-dir", str(root / "reports/audit"), *options])


def answer(task: Path) -> dict:
    """What a coding agent would write after reading the task."""
    text, kind = task.read_text(), task.name.split("-")[0]
    if kind == "review":
        return {"findings": [FINDING, SQL, FAKE] if "logic flaws" in text else []}
    if kind == "investigate":
        return {"actions": [{"tool": "read", "argument": "shop.py"}] if "Step 1 of" in text else [], "findings": [], "assessments": [], "done": "Step 1 of" not in text}
    if kind == "challenge":
        return {"verdicts": [{"finding_id": i, "verdict": "confirmed", "reason": "r"} for i in re.findall(r'^\{"finding_id": "([^"]+)"', text, re.M)]}
    return {"edits": []}


def reply(root):
    tasks = sorted((root / "reports/audit/agent/tasks").glob("*.md"))
    for t in tasks:
        path = Path(re.search(r"schema to `([^`]+)`", t.read_text()).group(1))
        path.write_text("```json\n" + json.dumps(answer(t)) + "\n```\n")
    return [t.name.split("-")[0] for t in tasks]


def test_the_agent_answers_step_by_step_until_it_finishes(shop):
    result, rounds = run(shop), []
    while result.exit_code == 3:
        assert "NOT FINISHED" in result.output and "--continue" in result.output and not (shop / "reports/audit/report.md").exists()
        for task in (shop / "reports/audit/agent/tasks").iterdir():
            assert "Zx81" not in task.read_text()
        rounds.append(set(reply(shop)))
        assert len(rounds) < 10
        result = run(shop, "--continue")
    assert result.exit_code == 0, result.output
    # Each step waits for the previous one: nobody debates before everything has been found.
    assert rounds == [{"review"}, {"investigate"}, {"investigate"}, {"challenge"}, {"fix"}]
    out = json.loads((shop / "reports/audit/findings.json").read_text())
    titles = [f["title"] for f in out["findings"]]
    assert "Order without owner check" in titles and "Made up" not in titles  # the agent is checked like any other model
    assert "SQL again" not in titles and sum(f["cwe"] == "CWE-89" for f in out["findings"]) == 1  # where it is built and where it is used
    report = (shop / "reports/audit/report.md").read_text()
    assert "the agent that ran it" in report and not any(f["file"].startswith("reports/") for f in out["findings"])


def test_answers_that_came_with_the_repository_are_not_used(shop):
    run(shop)
    reply(shop)
    before = sorted(p.name for p in (shop / "reports/audit/agent/tasks").iterdir())
    result = run(shop)  # a new audit, without --continue
    assert result.exit_code == 3 and sorted(p.name for p in (shop / "reports/audit/agent/tasks").iterdir()) == before
    assert not list((shop / "reports/audit/agent/answers").iterdir())


def test_a_link_as_folder_is_rejected(shop, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "answers").mkdir(parents=True)
    (elsewhere / "answers/important.json").write_text("{}")
    (shop / "reports/audit").mkdir(parents=True)
    (shop / "reports/audit/agent").symlink_to(elsewhere)
    assert run(shop).exit_code == 2 and (elsewhere / "answers/important.json").exists()


@pytest.mark.parametrize("bad", ["", "not json", '{"findings": [{"title": "x"}]}', '{"other": 1}'])
def test_an_invalid_answer_is_asked_again_with_the_reason(shop, bad):
    run(shop)
    task = next((shop / "reports/audit/agent/tasks").glob("review-*.md"))
    (shop / f"reports/audit/agent/answers/{task.stem}.json").write_text(bad)
    result = run(shop, "--continue")
    assert result.exit_code == 3 and "was not valid" in result.output and "was not valid" in task.read_text()


def test_changing_the_code_invalidates_only_its_answers(shop):
    (shop / "Dockerfile").write_text("FROM scratch\nUSER app\n")
    run(shop)
    reply(shop)
    (shop / "shop.py").write_text(CODE + "\n\ndef other(db):\n    return db.get(request.args['x'])\n")
    result = run(shop, "--continue")
    pending = [p.read_text() for p in (shop / "reports/audit/agent/tasks").iterdir()]
    assert result.exit_code == 3 and pending and all("def other" in t for t in pending)


def test_its_own_results_are_not_part_of_the_project(shop):
    (shop / "reports/audit").mkdir(parents=True)
    (shop / "reports/audit/old.json").write_text('{"password": "Zx81kQpLm92TtBvv"}')
    paths = lambda results: [f.path for f in collect(shop, results=results)[0]]
    assert paths(None) == ["reports/audit/old.json", "shop.py"] and paths(shop / "reports/audit") == ["shop.py"]
    assert paths(shop) == paths(shop.parent) == paths(None)  # a results folder that contains the project does not hide it
    assert any(r.reason == "folder of the results" for r in collect(shop, results=shop / "reports/audit")[1])


def test_options_that_do_not_fit(shop):
    assert run(shop, "--system", "local").exit_code == 2
    assert CliRunner().invoke(app, ["audit", str(shop), "--continue"]).exit_code == 2


def test_the_configured_model_comes_back_afterwards(shop, tmp_path):
    from centinelagents import llm

    assert swarm.audit(shop, offline=True, host=HostLLM(tmp_path / "agent")) is None
    assert llm.get_llm() is None


def test_plugin_matches_the_command():
    market = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
    plugin = ROOT / market["plugins"][0]["source"]
    assert json.loads((plugin / ".claude-plugin/plugin.json").read_text())["name"] == market["plugins"][0]["name"]
    skill = (plugin / "skills/security-audit/SKILL.md").read_text()
    front, body = skill.split("---\n")[1:3]
    assert re.search(r"^name: security-audit$", front, re.M) and len(re.search(r"^description: (.+)$", front, re.M).group(1)) <= 1024
    known = "".join(CliRunner().invoke(app, [c, "--help"], env={"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"}).output for c in ("audit", "inspect", "fleet", "feed"))
    for option in set(re.findall(r"`[^`]*?(--[a-z-]+)", body)):
        assert option in known, option
    # Approving `centinel audit` in advance would also approve --test-cmd, which runs any command.
    assert "allowed-tools" not in front
