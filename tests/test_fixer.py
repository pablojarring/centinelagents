import json
import subprocess
from pathlib import Path

import pytest

import centinelagents.graph as graph_mod
from centinelagents.enrich import apply_enrichment
from centinelagents.fixer import FixError, apply_plan, plan_fixes
from centinelagents.scanner import load_trivy_json, parse_trivy

FIXTURE = Path(__file__).parent / "fixtures" / "trivy_sample.json"

REQUIREMENTS = "flask==2.3.0\nrequests==2.28.0  # http\nnumpy\n"
PACKAGE_JSON = {"name": "demo", "dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"jest": "29.0.0"}}
POM = """<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
    </dependency>
  </dependencies>
</project>
"""


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "pom.xml").write_text(POM)
    (tmp_path / "requirements.txt").write_text(REQUIREMENTS)
    (tmp_path / "package.json").write_text(json.dumps(PACKAGE_JSON, indent=2) + "\n")
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "add", ".")
    git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init")
    return tmp_path


def findings():
    fs = parse_trivy(load_trivy_json(FIXTURE))
    return fs


def test_plan_updates_manifests_and_skips_os_packages(repo):
    plan = plan_fixes(findings(), repo)
    by_pkg = {fx.package: fx for fx in plan.fixes}
    assert by_pkg["requests"].new == "2.31.0" and by_pkg["requests"].old == "==2.28.0"
    assert by_pkg["org.apache.logging.log4j:log4j-core"].new == "2.15.0"
    assert "requests==2.31.0  # http" in plan.new_contents["requirements.txt"]
    assert "<version>2.15.0</version>" in plan.new_contents["app/pom.xml"]
    assert "<version>4.13.2</version>" in plan.new_contents["app/pom.xml"]  # junit intacto
    assert not any("apt" in s for s in plan.skipped)  # apt no tiene corrección, no se intenta


def test_npm_keeps_range_prefix(repo, tmp_path):
    from centinelagents.models import Finding

    f = Finding(cve="CVE-2020-8203", package="lodash", installed_version="4.17.15", fixed_version="4.17.19",
                pkg_type="npm", target="package.json")
    plan = plan_fixes([f], repo)
    assert json.loads(plan.new_contents["package.json"])["dependencies"]["lodash"] == "^4.17.19"


def test_apply_creates_branch_and_commit(repo):
    plan = plan_fixes(findings(), repo)
    branch = apply_plan(plan, repo, branch="centinel/test")
    head = subprocess.run(["git", "-C", str(repo), "branch", "--show-current"], capture_output=True, text=True).stdout.strip()
    assert branch == head == "centinel/test"
    log = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%B"], capture_output=True, text=True).stdout
    assert "CVE-2021-44228" in log and "requests" in log


def test_apply_refuses_dirty_files(repo):
    (repo / "requirements.txt").write_text(REQUIREMENTS + "pandas\n")
    with pytest.raises(FixError):
        apply_plan(plan_fixes(findings(), repo), repo)


@pytest.mark.parametrize("own", [True, False])
def test_commit_identity(repo, monkeypatch, own):
    # Sin identidad de git (contenedor, CI) el commit debe funcionar; con identidad, se respeta.
    for var in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", "/dev/null")
    git(repo, "config", "user.useConfigOnly", "true")
    if own:
        git(repo, "config", "user.name", "Ana")
        git(repo, "config", "user.email", "ana@example.com")
    apply_plan(plan_fixes(findings(), repo), repo, branch="centinel/test")
    log = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%an|%cn"], capture_output=True, text=True)
    assert log.stdout.strip() == ("Ana|Ana" if own else "CentinelAgents|CentinelAgents")


def test_graph_fix_and_pr(monkeypatch, repo):
    monkeypatch.setattr(graph_mod, "enrich", lambda fs, offline=False: (apply_enrichment(fs, {}, {}), []))
    monkeypatch.setattr(graph_mod, "get_llm", lambda: None)
    opened = {}

    def fake_pr(root, branch, title, body):
        opened.update(branch=branch, title=title, body=body)
        return "https://github.com/demo/demo/pull/1"

    monkeypatch.setattr(graph_mod, "open_pull_request", fake_pr)
    state = graph_mod.build_graph().invoke(
        {"target": str(repo), "from_json": str(FIXTURE), "top": 5, "fix": True, "open_pr": True}
    )
    assert state["fix_result"]["pr_url"].endswith("/pull/1")
    assert "CVE-2021-44228" in opened["body"] and "fix(deps)" in opened["title"]
    assert "Correcciones aplicadas por el agente" in state["report"]
