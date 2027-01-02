import pytest

from centinelagents.models import Finding
from centinelagents.swarm.models import SourceFile
from centinelagents.usage import NOT_FOUND, describe, locate

TESTS = ["only in tests or examples"]


def where(package, kind, *files):
    cve = Finding(cve="CVE-2026-1", package=package, installed_version="1.0", pkg_type=kind)
    return locate([cve], [SourceFile(path=p, lang=lang, text=text, in_test=p.startswith("tests/")) for p, lang, text in files])[0].used_in


@pytest.mark.parametrize("package, kind, lang, text, line", [
    ("requests", "pip", "python", "import os\nimport requests", 2),
    ("requests", "uv", "python", "def f():\n    from requests.adapters import HTTPAdapter", 2),
    ("PyYAML", "pip", "python", "from yaml import load", 1),
    ("Flask-Login", "poetry", "python", "import flask_login", 1),
    ("protobuf", "pip", "python", "from google import protobuf", 1),
    ("lodash", "npm", "javascript", "const a = 1;\nconst _ = require('lodash')", 2),
    ("lodash", "npm", "javascript", "import {\n  get,\n} from 'lodash/fp'", 3),
    ("@scope/lib", "pnpm", "javascript", "export * from \"@scope/lib\"", 1),
    ("lodash", "yarn", "javascript", "const x = await import('lodash')", 1),
    ("polyfill", "npm", "javascript", "import 'polyfill'", 1),
    ("golang.org/x/crypto", "gomod", "go", 'package a\n\nimport (\n\t"fmt"\n\n\tssh "golang.org/x/crypto/ssh"\n)', 6),
    ("golang.org/x/crypto", "gomod", "go", 'package a\nimport "golang.org/x/crypto/ssh"', 2),
])
def test_finds_the_import(package, kind, lang, text, line):
    assert where(package, kind, ("app", lang, text)) == [f"app:{line}"]


@pytest.mark.parametrize("package, kind, lang, text", [
    ("requests", "pip", "python", "import requests_mock\nfrom .requests import x\nx = 'import requests'  # import requests"),
    ("requests", "pip", "python", "import requests\ndef ("),
    ("lodash", "npm", "javascript", "// require('lodash')\nimport x from 'lodash-es'\nimport y from './lodash'"),
    ("golang.org/x/crypto", "gomod", "go", 'package a\nimport (\n\t// "golang.org/x/crypto/ssh"\n\t"golang.org/x/cryptox"\n)'),
])
def test_does_not_make_up_an_import(package, kind, lang, text):
    assert where(package, kind, ("app", lang, text)) == [NOT_FOUND]


def test_tests_are_told_apart_and_what_is_not_known_is_not_claimed():
    assert where("requests", "pip", ("tests/a.py", "python", "import requests")) == TESTS
    assert where("requests", "pip", ("tests/a.py", "python", "import requests"), ("b.py", "python", "import requests")) == ["b.py:1"]
    assert where("org.slf4j:slf4j-api", "pom", ("A.java", "java", "import org.slf4j.Logger;")) == []
    assert where("openssl", "debian", ("a.py", "python", "import openssl")) == []  # a package of an image


def test_it_changes_the_order_but_never_the_priority():
    def cve(name, priority):
        return Finding(cve="CVE-1", package=name, installed_version="1", pkg_type="pip", priority=priority)

    done = locate([cve("unused", "P1"), cve("used", "P1"), cve("used", "P2"), cve("unused", "P2")], [SourceFile(path="a.py", lang="python", text="import used\nimport used.b")])
    assert [(c.package, c.priority) for c in done] == [("used", "P1"), ("unused", "P1"), ("used", "P2"), ("unused", "P2")]
    assert describe(done[0]) == "a.py:1 and 1 more"
