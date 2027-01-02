"""Suggested changes: they are generated, validated by scanning again, and applied on an isolated branch.

No change is accepted on trust. Every edit, whether from a rule or from the LLM, must:
1. refer to a real finding in the same file and to a fragment that exists exactly once;
2. leave a syntactically valid file (Python and JSON);
3. make the finding it claims to fix disappear, without introducing others.
"""

from __future__ import annotations

import ast
import difflib
import json
import keyword
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from datetime import datetime, timezone
from importlib.resources import files as package_files
from pathlib import Path, PurePosixPath

from ..fixer import FixError, _commit, _git
from . import infra, network
from .models import CodeFinding, Edit, Rejected, SourceFile
from .rules import find_secrets, scan_file

KIT_NAME = "centinel_pqc.py"
_MAX_EDIT_LINES = 80

_RANDOM = r"(?<![\w.])random\.(?=(?:choice|choices|randint|random|randrange|getrandbits|sample|randbytes)\()"
# (rule, pattern on the line, replacement, explanation, risk)
_LINE_FIXES: list[tuple[str, str, str, str, str]] = [
    ("PQC-SSH", r"^(\s*KexAlgorithms[ =]+)", r"\1mlkem768x25519-sha256,",
     "Offers the hybrid exchange first; old clients keep negotiating the classical ones. Requires OpenSSH ≥ 9.9.", "needs_testing"),
    ("PQC-TLS", r"^(\s*ssl_ecdh_curve\s+)", r"\1X25519MLKEM768:",
     "Offers the hybrid group first and keeps the classical ones. Requires nginx with OpenSSL ≥ 3.5.", "needs_testing"),
    ("PQC-TLS", r"^(\s*ssl-default-(?:bind|server)-curves\s+)", r"\1X25519MLKEM768:",
     "Offers the hybrid group first and keeps the classical ones. Requires HAProxy with OpenSSL ≥ 3.5.", "needs_testing"),
    ("PQC-TLS", r"^(\s*)ssl_protocols\b[^;]*;", r"\1ssl_protocols TLSv1.2 TLSv1.3;",
     "Enables TLS 1.3, needed for the post-quantum exchange, and removes the obsolete versions.", "needs_testing"),
    ("CRY-TLS-OLD", r"^(\s*)ssl_protocols\b[^;]*;", r"\1ssl_protocols TLSv1.2 TLSv1.3;",
     "Removes the obsolete versions. Clients that only speak TLS 1.0 or 1.1 will stop connecting.", "needs_testing"),
    ("PQC-TLS", r"(CurvePreferences\s*:\s*\[\]tls\.CurveID\{)", r"\1tls.X25519MLKEM768, ",
     "Offers the hybrid group first. Requires Go ≥ 1.24.", "needs_testing"),
    ("CRY-TLS-OLD", r"(MinVersion\s*:\s*tls\.Version)(?:SSL30|TLS10|TLS11)", r"\1TLS12", "Requires TLS 1.2 as a minimum.", "needs_testing"),
    ("CRY-TLS-VERIFY", r"(InsecureSkipVerify\s*:\s*)true", r"\1false",
     "Turns verification back on. If the server uses an internal authority, add its certificate to RootCAs.", "needs_testing"),
    ("CRY-TLS-VERIFY", r"(rejectUnauthorized\s*:\s*)false", r"\1true",
     "Turns verification back on. If the server uses an internal authority, pass it in the ca option.", "needs_testing"),
    ("CRY-TLS-VERIFY", r"(\bverify\s*=\s*)False", r"\1True",
     "Turns verification back on. If the server uses an internal authority, pass the path to its certificate in verify.", "needs_testing"),
    ("INJ-YAML", r"\byaml\.(?:unsafe_|full_)load\(", "yaml.safe_load(", "Loads basic types only.", "needs_testing"),
    ("INJ-YAML", r"\byaml\.load\(([^(),]+)(?:,\s*(?:Loader\s*=\s*)?yaml\.\w+)?\)", r"yaml.safe_load(\1)", "Loads basic types only.", "needs_testing"),
    ("CRY-RANDOM", _RANDOM, "random.SystemRandom().", "Uses the system's cryptographic generator with the same interface.", "low"),
    ("INJ-PATH", r"\.extractall\(\)", '.extractall(filter="data")', "Rejects paths outside the destination.", "low"),
    ("INJ-PATH", r"\.extractall\(([^()]+)\)", r'.extractall(\1, filter="data")', "Rejects paths outside the destination.", "low"),
    ("CFG-DEBUG", r"(\bdebug\s*=\s*|\bDEBUG\s*=\s*)True", r"\1False", "Turns debugging off.", "low"),
    ("NET-EXPOSED", r"^(\s*-\s*[\"']?)(\d+:\d+(?:/tcp)?[\"']?\s*)$", r"\g<1>127.0.0.1:\2",
     "Publishes the port only on the machine itself. The other containers still reach it by name.", "needs_testing"),
    ("TF-PUBLIC", r"(\bpublicly_accessible\s*=\s*)true", r"\1false", "Takes the database off the Internet; check who connects from outside.", "needs_testing"),
    ("HST-SSH-ROOT", r"(?i)^(\s*PermitRootLogin\s+)yes\b", r"\1no", "Before applying it, check that another account can log in and use sudo.", "needs_testing"),
    ("HST-SSH-EMPTY", r"(?i)^(\s*PermitEmptyPasswords\s+)yes\b", r"\1no", "Rejects accounts without a password.", "low"),
    ("PQC-DEP", r"(?i)^(\s*[\"']?cryptography)\s*(?:==|~=|<=?)\s*[\d.*]+", r"\1>=48",
     "First version that includes ML-KEM and ML-DSA in its packages. It is a major version jump: check its changelog.", "needs_testing"),
]


def _pass_as_data(sf: SourceFile, line: int) -> tuple[str, str] | None:
    """render_template_string("Hello " + name) -> render_template_string("Hello {{ name }}", name=name)

    Only when each piece can be told apart with certainty; anything else is left for the fixer or for a person."""
    try:
        calls = [n for n in ast.walk(ast.parse(sf.text)) if isinstance(n, ast.Call) and n.lineno == line and n.args
                 and ast.unparse(n.func).split(".")[-1] == "render_template_string"]
    except (SyntaxError, ValueError, RecursionError):
        return None
    if len(calls) != 1 or any(k.arg is None for k in calls[0].keywords) or len(calls[0].args) > 1:
        return None
    call, first = calls[0], calls[0].args[0]
    pieces: list[ast.expr] = []

    def split(node: ast.expr) -> bool:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return split(node.left) and split(node.right)
        if isinstance(node, ast.JoinedStr):
            return all(split(v) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            pieces.append(node.value)
            return node.conversion == -1 and node.format_spec is None
        pieces.append(node)
        return isinstance(node, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) or isinstance(node, ast.Constant) and isinstance(node.value, str)

    if not split(first) or not any(isinstance(p, ast.Constant) for p in pieces):
        return None
    given = {k.arg: ast.unparse(k.value) for k in call.keywords}
    template, extra = "", {}
    for p in pieces:
        if isinstance(p, ast.Constant):
            template += p.value
            continue
        value = ast.unparse(p)
        base = p.id if isinstance(p, ast.Name) else next((a.value for a in getattr(p, "args", []) if isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.isidentifier()), "value")
        name = next(n for n in (base, *(f"{base}_{i}" for i in range(2, 50))) if {**given, **extra}.get(n, value) == value and not keyword.iskeyword(n))
        extra[name] = value
        template += "{{ " + name + " }}"
    old = ast.get_source_segment(sf.text, call)
    text = json.dumps(template, ensure_ascii=False) if "'" in template or '"' not in template else repr(template)
    arguments = [text, *(f"{k}={v}" for k, v in {**given, **extra}.items())]
    return (old, f"{ast.unparse(call.func)}({', '.join(arguments)})") if old and ast.literal_eval(text) == template else None


def rule_edits(findings: list[CodeFinding], files: dict[str, SourceFile]) -> list[Edit]:
    """Mechanical, single-line fixes, for cases where the change is unambiguous."""
    edits: list[Edit] = []
    touched: set[tuple[str, int]] = set()
    for f in findings:
        if f.source != "rule" or f.in_test or f.scope == "system" or (f.file, f.line) in touched:
            continue
        if f.rule == "INJ-TEMPLATE":
            if files[f.file].lang == "python" and (change := _pass_as_data(files[f.file], f.line)):
                edits.append(Edit(finding_id=f.id, file=f.file, old=change[0], new=change[1], risk="needs_testing",
                                  explanation="The template stays fixed and the value is passed as data, so the engine shows it instead of running it. Flask also escapes its HTML."))
                touched.add((f.file, f.line))
            continue
        lines = files[f.file].text.split("\n")
        depth = len(lines[f.line - 1]) - len(lines[f.line - 1].lstrip())
        # A call can span several lines: search the following ones until the pattern is found.
        for offset in range(0, 25 if f.rule == "NET-EXPOSED" else 8):
            if f.line - 1 + offset >= len(lines):
                break
            line = lines[f.line - 1 + offset]
            if f.rule == "NET-EXPOSED" and offset and line.strip() and len(line) - len(line.lstrip()) <= depth:
                break  # the next service starts here
            hit = next(((new, why, risk) for rule, rx, repl, why, risk in _LINE_FIXES if rule == f.rule
                        for new in [re.sub(rx, repl, line)] if new != line), None)
            if hit:
                edits.append(Edit(finding_id=f.id, file=f.file, old=line, new=hit[0], line=f.line + offset,
                                  explanation=hit[1], risk=hit[2]))
                touched.add((f.file, f.line))
                break
    return edits


def _apply(text: str, edit: Edit) -> str:
    if edit.line is not None:
        lines = text.split("\n")
        if edit.line > len(lines) or lines[edit.line - 1] != edit.old:
            raise ValueError("the line no longer matches the original")
        lines[edit.line - 1] = edit.new
        return "\n".join(lines)
    count = text.count(edit.old)
    if not edit.old.strip() or count != 1:
        raise ValueError(f"the fragment to replace appears {count} times; it must appear exactly once")
    return text.replace(edit.old, edit.new)


def _counts(sf: SourceFile) -> Counter:
    topology, more, _ = infra.analyze([sf])
    return Counter(f.rule for f in [*scan_file(sf), *more, *network.check(topology)] if f.severity not in {"INFO", "LOW"})


def _check(before: SourceFile, after: SourceFile, target: CodeFinding) -> None:
    if after.lang == "python":
        try:
            ast.parse(after.text)
        except SyntaxError as exc:
            raise ValueError(f"the result is not valid Python: {exc.msg}") from exc
    if after.lang == "json":
        try:
            json.loads(after.text)
        except json.JSONDecodeError as exc:
            raise ValueError("the result is not valid JSON") from exc
    old, new = _counts(before), _counts(after)
    added = {r for r in new if new[r] > old[r]}
    if added:
        raise ValueError(f"introduces new findings ({', '.join(sorted(added))})")
    if target.source == "rule" and target.severity not in {"INFO", "LOW"} and new[target.rule] >= old[target.rule]:
        raise ValueError("the finding is still present after the change")


def validate(edits: list[Edit], findings: list[CodeFinding], files: dict[str, SourceFile],
             ) -> tuple[list[Edit], dict[str, str], list[Rejected]]:
    """Applies in memory the edits that pass the checks. Returns (accepted, contents, rejected)."""
    by_id = {f.id: f for f in findings}
    current: dict[str, SourceFile] = {}
    accepted: list[Edit] = []
    rejected: list[Rejected] = []
    done: set[str] = set()
    for edit in edits:
        target = by_id.get(edit.finding_id)
        where = f"{edit.file}:{edit.line or (target.line if target else 0)}"
        try:
            if target is None or edit.file not in files or target.file != edit.file:
                raise ValueError("does not match a finding in that file")
            if edit.finding_id in done:
                raise ValueError("the finding already has an accepted change")
            if "[REDACTED]" in edit.old or "[REDACTED]" in edit.new:
                raise ValueError("touches a secret: it must be rotated by hand")
            if max(edit.old.count("\n"), edit.new.count("\n")) > _MAX_EDIT_LINES:
                raise ValueError(f"changes more than {_MAX_EDIT_LINES} lines")
            before = current.get(edit.file, files[edit.file])
            after = before.model_copy(update={"text": _apply(before.text, edit)})
            if after.text == before.text:
                raise ValueError("changes nothing")
            _check(before, after, target)
        except ValueError as exc:
            rejected.append(Rejected(what=f"change ({edit.author})", where=where, reason=str(exc)))
            continue
        current[edit.file] = after
        accepted.append(edit)
        done.add(edit.finding_id)
    return accepted, {path: sf.text for path, sf in current.items()}, rejected


def kit_source() -> str:
    return package_files("centinelagents.kit").joinpath(KIT_NAME).read_text(encoding="utf-8")


def add_kit(contents: dict[str, str], files: dict[str, SourceFile]) -> dict[str, str]:
    """If a change imports the post-quantum kit, places it next to the file that uses it."""
    extra: dict[str, str] = {}
    for path, text in contents.items():
        if path.endswith(".py") and re.search(r"(?m)^\s*(?:from\s+[\w.]*centinel_pqc\s+import|import\s+centinel_pqc)", text):
            dest = (PurePosixPath(path).parent / KIT_NAME).as_posix()
            if dest not in files:
                extra[dest] = kit_source()
    return {**contents, **extra}


def unified_diff(contents: dict[str, str], files: dict[str, SourceFile]) -> str:
    """Patch in git format, applicable with `git apply`."""
    out: list[str] = []
    for path in sorted(contents):
        old = files[path].text if path in files else ""
        name = f"a/{path}" if path in files else "/dev/null"
        out.append(f"diff --git a/{path} b/{path}\n" + ("" if path in files else "new file mode 100644\n"))
        for line in difflib.unified_diff(_lines(old), _lines(contents[path]), name, f"b/{path}"):
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _lines(text: str) -> list[str]:
    """Like splitlines(keepends=True), but only splits on \\n, same as git."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def safe_diff(contents: dict[str, str], files: dict[str, SourceFile]) -> str | None:
    """The patch, or None if its context would expose a secret from the original file."""
    diff = unified_diff(contents, files)
    return None if find_secrets(diff, "conf") else diff


def apply_in_worktree(contents: dict[str, str], repo: str | Path, message: str, branch: str | None = None,
                      test_cmd: str | None = None, timeout: int = 1800) -> tuple[str, str]:
    """Creates a branch with the changes without touching the user's working copy.

    Uses a temporary worktree. If `test_cmd` is given and fails, no branch is left. Returns (branch, test result).
    """
    root = Path(_git(Path(repo), "rev-parse", "--show-toplevel"))
    prefix = Path(repo).resolve().relative_to(root.resolve())
    dirty = _git(Path(repo), "status", "--porcelain", "--untracked-files=all", "--", *sorted(contents))
    if dirty:
        raise FixError("There are uncommitted changes in files that would be modified:\n" + dirty)
    branch = branch or "centinel/pqc-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    parent = Path(tempfile.mkdtemp(prefix="centinel-"))
    tree = parent / "wt"
    committed = False
    _git(root, "worktree", "add", "-q", "-b", branch, str(tree), "HEAD")
    try:
        paths = []
        for rel, text in contents.items():
            dest = tree / prefix / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("w", encoding="utf-8", newline="") as fh:
                fh.write(text)
            paths.append((prefix / rel).as_posix())
        _git(tree, "add", "--", *paths)
        tests = "not run (use --test-cmd)"
        if test_cmd:
            try:
                # This is the command written by whoever runs the audit. centinel: ignore INJ-CMD
                proc = subprocess.run(test_cmd, shell=True, cwd=tree / prefix, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise FixError(f"The tests took longer than {timeout} s; the branch was not created.") from exc
            if proc.returncode != 0:
                tail = "\n".join((proc.stdout + proc.stderr).strip().splitlines()[-15:])
                raise FixError(f"The tests failed with the changes (exit code {proc.returncode}); the branch was not created.\n{tail}")
            tests = f"passed: `{test_cmd}`"
        _commit(tree, message)
        committed = True
        return branch, tests
    finally:
        subprocess.run(["git", "-C", str(root), "worktree", "remove", "--force", str(tree)], capture_output=True)
        shutil.rmtree(parent, ignore_errors=True)
        if not committed:
            subprocess.run(["git", "-C", str(root), "branch", "-D", branch], capture_output=True)
