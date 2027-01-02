"""Where the code of a project imports each vulnerable package. It reads the code: nothing is installed or run.

It answers "what do I look at first?", never "am I safe?". A package without an import can still be used by another package,
by a framework or by its name in a configuration, so this never lowers a priority.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections.abc import Iterable

from .deps import normal
from .models import Finding
from .swarm.models import SourceFile

_PYTHON = {"pip", "pipenv", "poetry", "uv", "pdm"}
_NODE = {"npm", "yarn", "pnpm"}
NOT_FOUND = "no import found"

# Packages that are imported with another name. Only the common ones: for the rest, the answer is "no import found".
_IMPORTED_AS = {
    "attrs": ("attr", "attrs"), "beautifulsoup4": ("bs4",), "djangorestframework": ("rest_framework",), "gitpython": ("git",), "grpcio": ("grpc",),
    "msgpack-python": ("msgpack",), "mysqlclient": ("MySQLdb",), "opencv-python": ("cv2",), "opencv-python-headless": ("cv2",), "pillow": ("PIL",),
    "protobuf": ("google.protobuf",), "psycopg2-binary": ("psycopg2",), "pycryptodome": ("Crypto",), "pycryptodomex": ("Cryptodome",), "pyjwt": ("jwt",),
    "pyopenssl": ("OpenSSL",), "python-dateutil": ("dateutil",), "python-docx": ("docx",), "python-dotenv": ("dotenv",), "python-jose": ("jose",),
    "python-ldap": ("ldap",), "python-multipart": ("multipart", "python_multipart"), "pyyaml": ("yaml",), "scikit-learn": ("sklearn",),
    "setuptools": ("setuptools", "pkg_resources"), "websocket-client": ("websocket",),
}
_JS = re.compile(r"""(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s+)(['"])([^'"\n]+)\1""")
_GO = re.compile(r'(?ms)^import\s*\((.*?)^\s*\)|^import\s+((?:[\w.]+\s+)?"[^"\n]+")')


def _python(text: str) -> Iterable[tuple[str, int]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from ((a.name, node.lineno) for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            yield from ((f"{node.module}.{a.name}", node.lineno) for a in node.names)  # "from google import protobuf"


def _javascript(text: str) -> Iterable[tuple[str, int]]:
    for m in _JS.finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        if not text[start:m.start()].lstrip().startswith(("//", "*", "/*")):
            yield m.group(2), text.count("\n", 0, m.start(2)) + 1


def _go(text: str) -> Iterable[tuple[str, int]]:
    for block in _GO.finditer(text):
        group = 1 if block.group(1) is not None else 2
        for m in re.finditer(r'(?m)^(?!\s*//)[^"\n]*"([^"\n]+)"', block.group(group)):
            yield m.group(1), text.count("\n", 0, block.start(group) + m.start(1)) + 1


_READ = {"python": _python, "javascript": _javascript, "go": _go}


def _names(c: Finding) -> tuple[str, str, tuple[str, ...]] | None:
    """(language, separator, names) with which the code would import the package, or None if it is not known how."""
    if c.pkg_type in _PYTHON:
        name = normal("PyPI", c.package)
        return "python", ".", _IMPORTED_AS.get(name, (name.replace("-", "_"), name.replace("-", ".")))
    if c.pkg_type in _NODE:
        return "javascript", "/", (c.package,)
    if c.pkg_type == "gomod":
        return "go", "/", (c.package,)
    return None


def locate(cves: list[Finding], files: Iterable[SourceFile]) -> list[Finding]:
    """Fills in `used_in`, and puts first, within each priority, what the code imports."""
    wanted = {names[0] for c in cves if (names := _names(c))}
    places: dict[str, list[tuple[str, str, int, bool]]] = {lang: [] for lang in wanted}
    if wanted:
        for sf in sorted(files, key=lambda f: f.path):
            if sf.lang in wanted and not sf.live:
                places[sf.lang] += [(module, sf.path, line, sf.in_test) for module, line in _READ[sf.lang](sf.text)]
    for c in cves:
        names = _names(c)
        if names is None:
            continue
        lang, separator, mine = names
        fold = str.lower if lang == "python" else str
        mine = tuple(fold(n) for n in mine)
        found = [(path, line, test) for module, path, line, test in places[lang]
                 if any(fold(module) == n or fold(module).startswith(n + separator) for n in mine)]
        code = list(dict.fromkeys(f"{path}:{line}" for path, line, test in found if not test))
        c.used_in = code or (["only in tests or examples"] if found else [NOT_FOUND])
    return sorted(cves, key=lambda c: (c.priority, not imported(c)))


def imported(c: Finding) -> bool:
    return bool(c.used_in) and ":" in c.used_in[0]


def describe(c: Finding) -> str:
    more = len(c.used_in) - 1
    return (c.used_in[0] + (f" and {more} more" if more > 0 else "")) if c.used_in else "not checked"
