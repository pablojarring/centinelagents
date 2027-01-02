import json
import tomllib
from pathlib import Path

from typer.testing import CliRunner

from centinelagents import __version__
from centinelagents.cli import app

ROOT = Path(__file__).parent.parent


def test_the_version_is_the_same_everywhere():
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0 and result.output.strip() == f"centinel {__version__}"
    assert tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"] == __version__
    plugin = next((ROOT / "plugin").rglob("plugin.json"))
    assert json.loads(plugin.read_text())["version"] == __version__
    assert f"centinelagents@v{__version__}" in (ROOT / "README.md").read_text()  # the release that the example names
