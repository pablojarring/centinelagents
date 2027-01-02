import json
import re
import subprocess
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

import centinelagents.fleet as fleet
from centinelagents.cli import app

SQL = 'def find(db, name):\n    return db.execute(f"SELECT * FROM t WHERE name = \'{name}\'")\n'
RSA = ("from cryptography.hazmat.primitives.asymmetric import rsa, padding\nfrom cryptography.hazmat.primitives import hashes\n\n\n"
       "def seal(public, data):\n    return public.encrypt(data, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))\n")


def git(folder, *args):
    return subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", *args], cwd=folder, check=True, capture_output=True, text=True).stdout.strip()


def repo(folder: Path, **files) -> Path:
    folder.mkdir(parents=True)
    for name, text in files.items():
        (folder / f"{name}.py").write_text(text)
    git(folder, "init", "-q")
    git(folder, "add", "-A")
    git(folder, "commit", "-qm", "x")
    return folder


@pytest.fixture
def company(tmp_path, monkeypatch):
    for name in ("CENTINEL_MODEL", "CENTINEL_BASE_URL", "CENTINEL_PRIVATE_ONLY"):
        monkeypatch.delenv(name, raising=False)
    repo(tmp_path / "shop", shop=SQL)
    repo(tmp_path / "vault", vault=RSA, find=SQL)
    return tmp_path


def inventory(folder: Path, targets, **defaults) -> Path:
    path = folder / "inventory.yml"
    path.write_text(yaml.safe_dump({"defaults": {"offline": True, **defaults}, "targets": targets}))
    return path


def run(company, targets, *options, **defaults):
    return CliRunner().invoke(app, ["fleet", str(inventory(company, targets, **defaults)), "--out-dir", str(company / "out"), "--fail-on", "never", *options])


BOTH = [{"name": "shop", "source": "shop", "owner": "Sales"}, {"name": "vault", "source": "vault", "data_years": 25}]


def test_joins_several_targets_and_one_that_fails_does_not_stop_the_rest(company):
    result = run(company, [*BOTH, {"name": "lost", "source": "https://127.0.0.1:1/lost.git"}])
    assert result.exit_code == 2 and "lost: FAILED" in result.output  # a target without review is not a success
    data = {t["name"]: t for t in json.loads((company / "out/fleet.json").read_text())["targets"]}
    assert (data["shop"]["status"], data["vault"]["status"], data["lost"]["status"]) == ("done", "done", "failed")
    assert data["vault"]["retroactive_risk"] == 1 and data["shop"]["owner"] == "Sales"
    text = (company / "out/fleet.md").read_text()
    assert "**Reviewed:** 2 of 3 targets" in text and "| lost |" in text.split("## By target")[0]
    assert "shop, vault" in text.split("## Repeated in several targets")[1]
    assert re.search(r"\| 1 \| vault \| — \| 25 \| 1 \| 0 of \d", text)
    refs = [c["bom-ref"] for c in json.loads((company / "out/cbom.json").read_text())["components"]]
    assert len(refs) == len(set(refs)) and any(r.startswith("target/vault/crypto/RSA") for r in refs)
    assert (company / "out/shop/results.sarif").exists() and not list((company / "out/.sources").glob("*"))


def test_what_did_not_change_is_not_reviewed_again(company):
    assert run(company, BOTH).exit_code == 0
    (company / "vault/extra.py").write_text(SQL.replace("find", "other"))
    git(company / "vault", "add", "-A")
    git(company / "vault", "commit", "-qm", "y")
    result = run(company, BOTH)
    assert "shop: no changes" in result.output and "vault: no changes" not in result.output
    data = {t["name"]: t for t in json.loads((company / "out/fleet.json").read_text())["targets"]}
    assert data["vault"]["new"] == 1 and data["vault"]["no_longer_seen"] == 0 and sum(data["shop"]["priorities"].values()) > 0
    assert "no changes" not in run(company, BOTH, "--force").output
    assert "no changes" not in run(company, BOTH, "--max-age-days", "0").output
    assert "no changes" not in run(company, BOTH, data_years=30).output.split("vault:")[0]  # other settings, other result


def test_uncommitted_changes_are_always_reviewed(company):
    run(company, BOTH)
    (company / "shop/shop.py").write_text("x = 1\n")
    result = run(company, BOTH)
    assert "shop: 0 findings" in result.output


def test_remote_code_is_fetched_without_running_anything_and_deleted(company, monkeypatch):
    monkeypatch.setattr(fleet, "_PROTOCOLS", "file")
    monkeypatch.setattr(fleet.Target, "remote", True)
    marker = company / "ran"
    (company / "shop/.gitattributes").write_text("* filter=evil\n")
    (company / "shop/.gitmodules").write_text(f'[submodule "s"]\n\tpath = s\n\turl = {company / "vault"}\n')
    git(company / "shop", "add", "-A")
    git(company / "shop", "commit", "-qm", "y")
    template = company / "template/hooks"
    template.mkdir(parents=True)
    (template / "post-checkout").write_text(f"#!/bin/sh\ntouch {marker}\n")
    (template / "post-checkout").chmod(0o755)
    monkeypatch.setenv("GIT_TEMPLATE_DIR", str(template.parent))
    target = fleet.Target("shop", source=f"file://{company / 'shop'}", offline=True)
    out, = fleet.run([target], company / "out")
    assert out.status == "done" and out.commit == git(company / "shop", "rev-parse", "HEAD") and out.findings
    assert not marker.exists() and not (company / "out/.sources/shop").exists()


def test_rules_only_never_gets_the_model(company, monkeypatch):
    seen = {}

    def fake(command, **kw):
        if "centinelagents.cli" in command:
            seen[command[-1].rsplit("/")[-1]] = (command, kw["env"])
            return subprocess.CompletedProcess(command, 0, "", "")
        return real(command, **kw)

    real = subprocess.run
    monkeypatch.setattr(fleet.subprocess, "run", fake)
    monkeypatch.setenv("CENTINEL_MODEL", "openai:x")
    targets = [fleet.Target("shop", source=str(company / "shop")), fleet.Target("vault", source=str(company / "vault"), rules_only=True)]
    fleet.run(targets, company / "out", agent=True)
    command, env = seen["vault"]
    assert "CENTINEL_MODEL" not in env and "--agent" not in command and command[command.index("--max-llm") + 1] == "0"
    assert "CENTINEL_MODEL" in seen["shop"][1] and "--agent" in seen["shop"][0]


def test_with_an_agent_all_the_tasks_come_together(company):
    result = run(company, BOTH, "--agent", max_llm=5)
    assert result.exit_code == 3 and "--continue" in result.output
    while result.exit_code == 3:
        tasks = re.findall(r"^- (\S+\.md)$", result.output, re.M)
        assert tasks
        for t in map(Path, tasks):
            kind = t.name.split("-")[0]
            answer = {"review": {"findings": []}, "investigate": {"actions": [], "findings": [], "assessments": [], "done": True}, "challenge": {"verdicts": []}, "fix": {"edits": []}}[kind]
            Path(re.search(r"schema to `([^`]+)`", t.read_text()).group(1)).write_text(json.dumps(answer))
        result = run(company, BOTH, "--agent", "--continue", max_llm=5)
    assert result.exit_code == 0, result.output
    assert all(t["status"] == "done" for t in json.loads((company / "out/fleet.json").read_text())["targets"])


@pytest.mark.parametrize("target, reason", [
    ({"name": "../x", "source": "shop"}, "name"), ({"name": "x"}, "source or systems"), ({"name": "x", "source": "nowhere"}, "does not exist"),
    ({"name": "x", "source": "https://user:secret@host/x.git"}, "password"), ({"name": "x", "source": "ext::sh -c id"}, "does not exist"),
    ({"name": "x", "source": "http://host/x.git"}, "https or ssh"), ({"name": "x", "source": "--upload-pack=id"}, "https or ssh"),
    ({"name": "x", "source": "https://host/x.git", "ref": "--upload-pack=id"}, "ref"), ({"name": "x", "source": "shop", "test_cmd": "id"}, "unknown option"),
    ({"name": "x", "source": "shop", "max_llm": "many"}, "number"), ({"name": "x", "systems": ["ssh://-oProxyCommand=id"]}, "not a valid target"),
    ({"name": "fleet.md", "source": "shop"}, "used by the results"),
])
def test_a_wrong_inventory_is_rejected_whole(company, target, reason):
    result = run(company, [target])
    assert result.exit_code == 2 and reason in " ".join(result.output.split()) and "secret" not in result.output and not (company / "out/fleet.md").exists()


def test_discover_writes_an_inventory_that_works(company):
    repo(company / "team/shop", shop=SQL)
    text = CliRunner().invoke(app, ["fleet", str(company), "--discover"]).output
    (company / "found.yml").write_text(text)
    assert [t.name for t in fleet.load(company / "found.yml")] == ["shop", "shop-2", "vault"]


def test_plan_does_not_call_any_model(company, monkeypatch):
    monkeypatch.setenv("CENTINEL_MODEL", "anthropic:x")
    monkeypatch.setattr("langchain.chat_models.init_chat_model", lambda *a, **k: pytest.fail("model called"))
    result = run(company, [BOTH[0], BOTH[1] | {"rules_only": True}], "--plan", max_llm=3)
    assert result.exit_code == 0 and "vault: small" in result.output and "only rules" in result.output and "at most 3 calls" in result.output


def test_text_from_a_repository_cannot_break_the_joined_report():
    f = {"id": "1", "priority": "P1", "title": "a | b\n# c <script>", "file": "x`|y.py", "line": 1, "source": "rule", "rule": "R", "hndl": False}
    text = fleet.to_markdown([fleet.Outcome(fleet.Target("t"), "done", findings=[f])], "rules")
    assert "<script>" not in text and "\n# c" not in text and "a \\| b" in text
