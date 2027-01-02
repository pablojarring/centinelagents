"""Rules for Python on the AST: resolves imports and aliases, and ignores comments and strings."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from .catalog import canonical
from .models import CodeFinding, CryptoUse, SourceFile, Usage
from .rules import AUTHENTICATED, crypto_finding, make

_ASYM = "cryptography.hazmat.primitives.asymmetric."
_SECRET_VAR = re.compile(r"(?i)(token|secret|passw|nonce|otp|salt|session_?id|api_?key)")
_SQL = re.compile(r"(?i)^\s*(select\s|insert\s+into\s|update\s|delete\s+from\s|drop\s|alter\s|create\s|with\s+\w+\s+as\s)")
C, A, U = "confidentiality", "authenticity", "undetermined"

# Calls with a fixed cryptographic meaning: full name -> (algorithm, usage)
CALLS: dict[str, tuple[str, Usage]] = {
    _ASYM + "rsa.generate_private_key": ("RSA", U),
    _ASYM + "ec.generate_private_key": ("EC", U),
    _ASYM + "ec.derive_private_key": ("EC", U),
    _ASYM + "ec.ECDH": ("ECDH", C),
    _ASYM + "ec.ECDSA": ("ECDSA", A),
    _ASYM + "dsa.generate_private_key": ("DSA", A),
    _ASYM + "dh.generate_parameters": ("DH", C),
    _ASYM + "x25519.X25519PrivateKey.generate": ("X25519", C),
    _ASYM + "x448.X448PrivateKey.generate": ("X448", C),
    _ASYM + "ed25519.Ed25519PrivateKey.generate": ("Ed25519", A),
    _ASYM + "ed448.Ed448PrivateKey.generate": ("Ed448", A),
    _ASYM + "padding.OAEP": ("RSA-OAEP", C),
    _ASYM + "padding.PSS": ("RSA-Signature", A),
    _ASYM + "mlkem.MLKEM768PrivateKey.generate": ("ML-KEM-768", C),
    _ASYM + "mlkem.MLKEM1024PrivateKey.generate": ("ML-KEM-1024", C),
    _ASYM + "mldsa.MLDSA44PrivateKey.generate": ("ML-DSA-44", A),
    _ASYM + "mldsa.MLDSA65PrivateKey.generate": ("ML-DSA-65", A),
    _ASYM + "mldsa.MLDSA87PrivateKey.generate": ("ML-DSA-87", A),
    "Crypto.PublicKey.RSA.generate": ("RSA", U),
    "Crypto.PublicKey.DSA.generate": ("DSA", A),
    "Crypto.PublicKey.ECC.generate": ("EC", U),
    "Crypto.PublicKey.ElGamal.generate": ("ElGamal", C),
    "Crypto.Cipher.PKCS1_OAEP.new": ("RSA-OAEP", C),
    "Crypto.Cipher.PKCS1_v1_5.new": ("RSA-PKCS1v15", C),
    "Crypto.Signature.pkcs1_15.new": ("RSA-Signature", A),
    "Crypto.Signature.PKCS1_v1_5.new": ("RSA-Signature", A),
    "Crypto.Signature.pss.new": ("RSA-Signature", A),
    "Crypto.Signature.DSS.new": ("ECDSA", A),
    "Crypto.Signature.eddsa.new": ("Ed25519", A),
    "Crypto.Cipher.DES.new": ("DES", C),
    "Crypto.Cipher.DES3.new": ("3DES", C),
    "Crypto.Cipher.ARC2.new": ("RC2", C),
    "Crypto.Cipher.ARC4.new": ("RC4", C),
    "Crypto.Cipher.Blowfish.new": ("Blowfish", C),
    "Crypto.Hash.MD5.new": ("MD5", "integrity"),
    "Crypto.Hash.SHA1.new": ("SHA-1", "integrity"),
    "rsa.newkeys": ("RSA", U),
    "rsa.encrypt": ("RSA-PKCS1v15", C),
    "rsa.decrypt": ("RSA-PKCS1v15", C),
    "rsa.sign": ("RSA-Signature", A),
    "rsa.verify": ("RSA-Signature", A),
    "ecdsa.SigningKey.generate": ("ECDSA", A),
    "nacl.public.PrivateKey.generate": ("X25519", C),
    "nacl.public.Box": ("X25519", C),
    "nacl.public.SealedBox": ("X25519", C),
    "nacl.signing.SigningKey.generate": ("Ed25519", A),
    "paramiko.RSAKey.generate": ("RSA-Signature", A),
    "paramiko.ECDSAKey.generate": ("ECDSA", A),
    "hashlib.md5": ("MD5", "integrity"),
    "hashlib.sha1": ("SHA-1", "integrity"),
    "hashlib.sha256": ("SHA-256", "integrity"),
    "hashlib.sha384": ("SHA-384", "integrity"),
    "hashlib.sha512": ("SHA-512", "integrity"),
    "cryptography.hazmat.primitives.hashes.MD5": ("MD5", "integrity"),
    "cryptography.hazmat.primitives.hashes.SHA1": ("SHA-1", "integrity"),
    "cryptography.hazmat.primitives.ciphers.algorithms.AES": ("AES", C),
    "cryptography.hazmat.primitives.ciphers.algorithms.AES128": ("AES-128", C),
    "cryptography.hazmat.primitives.ciphers.algorithms.AES256": ("AES-256", C),
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM": ("AES", C),
    "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305": ("ChaCha20-Poly1305", C),
    "cryptography.fernet.Fernet": ("AES-128", C),
    **{f"cryptography.hazmat.{ns}.{name}": (algo, C)
       for ns in ("primitives.ciphers.algorithms", "decrepit.ciphers.algorithms")
       for name, algo in (("TripleDES", "3DES"), ("ARC4", "RC4"), ("Blowfish", "Blowfish"), ("RC2", "RC2"))},
}
_ECB = {"cryptography.hazmat.primitives.ciphers.modes.ECB", "Crypto.Cipher.AES.MODE_ECB"}
_FAST_HASHES = {"hashlib." + h for h in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b")}
_PICKLE = {"pickle.load", "pickle.loads", "cPickle.loads", "marshal.loads", "marshal.load", "shelve.open", "dill.loads",
           "joblib.load", "jsonpickle.decode"}
_SUBPROCESS = {"subprocess." + f for f in ("run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput")}
_OLD_TLS = {"PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1"}
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream", "Client", "AsyncClient", "Session"}


_MODES = "cryptography.hazmat.primitives.ciphers.modes."
_NONCE_MODES = {_MODES + m: i for m, i in (("CTR", 0), ("GCM", 0), ("CBC", 0), ("OFB", 0), ("CFB", 0))}
_HASH_CALL = re.compile(r"(?i)(?:^|_)(?:md5|sha\d+(?:_\d+)?|(?:\w+_)?hash)$")
_MAC_KEY = re.compile(r"(?i)secret|(?:^|_)key$")
_COMPARED = re.compile(r"(?i)(?:^|_)(?:h?mac|signature|digest|api_?key|auth_?token|csrf_?token|session_?token|secret|passw(?:or)?d(?:_?hash)?)$")
_PRIVATE = re.compile(r"(?i)^(?:passw(?:or)?d|passwd|ssn|cedula|credit_?card|card_?number|cvv|diagnosis|api_?key|secret|access_?token|private_?key)$")
_IDENTIFIER = re.compile(r"(?i)^(?:\w+_)?(?:email|phone|cedula|ssn|dni|passport|national_id|patient_id)(?:_\w+)?$")
_AI_FILE = re.compile(r"(?i)\b(?:openai|anthropic|langchain\w*|ollama|litellm|llama_?\w*|transformers|system_?prompt|chatgpt|llm)\b|_llm\b")
_PROMPT_VAR = re.compile(r"(?i)(?:^|_)(?:prompt|instructions?|system_message)(?:$|_)")
_PROMPT_SECRET = re.compile(r"(?i)(?:^|_)(?:secret|passw(?:or)?d|api_?key|private_?key|credentials?|access_?token|auth_?token)s?(?:$|_)")
_ACTING_TOOL = re.compile(r"(?i)^(?:tool_)?(?:send|delete|remove|transfer|pay|refund|execute|exec|run|shell|write|update|drop|create|deploy)(?:_\w+)?$")
_WEB = {"flask", "fastapi", "django", "starlette", "aiohttp", "tornado", "bottle", "http", "sanic", "quart"}
_REQUEST = re.compile(r"(?i)^(?:request|req|body|payload|form|params|query|query_params|event)$")
# Functions whose first argument is a template, not the name of a file.
_TEMPLATES = {"flask.render_template_string", "quart.render_template_string", "jinja2.Template", "django.template.Template", "mako.template.Template",
              "tornado.template.Template", "bottle.template", "bottle.SimpleTemplate", "chameleon.PageTemplate", "Cheetah.Template.Template"}
_FETCH = {"urllib.request.urlopen"} | {f"{m}.{v}" for m in ("requests", "httpx") for v in ("get", "post", "put", "patch", "delete", "head")}
_HTML = re.compile(r"(?i)<(?:html|body|div|p|h[1-6]|span|a|td|tr|li|script|img|form|input|b|i)\b[^>]*>?")


def _last(node: ast.AST) -> str:
    """Last component of a name: `user.email` -> "email", `row["ssn"]` -> "ssn"."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value
    return ""


def _values_in(node: ast.AST) -> list[ast.AST]:
    """Expressions whose value reaches the string: the pieces of an f-string, a sum, or the expression itself."""
    if isinstance(node, ast.JoinedStr):
        return [x for v in node.values if isinstance(v, ast.FormattedValue) for x in _values_in(v.value)]
    if isinstance(node, ast.BinOp):
        return _values_in(node.left) + _values_in(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"encode", "lower", "strip", "upper"}:
        return _values_in(node.func.value)
    return [node]


def _kw(node: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in node.keywords if k.arg == name), None)


def _is_false(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _strings(node: ast.expr | None) -> list[str]:
    """In the order in which they are written: `ast.walk` gives the last piece of a concatenation first."""
    found = [n for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)] if node else []
    return [n.value for n in sorted(found, key=lambda n: (n.lineno, n.col_offset))]


class _Visitor(ast.NodeVisitor):
    def __init__(self, sf: SourceFile):
        self.sf = sf
        self.found: list[CodeFinding] = []
        self.imports: dict[str, str] = {}
        self.modules: set[str] = set()
        self.scopes: list[dict[str, list[ast.expr]]] = [{}]
        self.functions: list[str] = []
        self.bodies: list[ast.AST] = []
        self.params: list[set[str]] = [set()]
        self.ai = bool(_AI_FILE.search(sf.text))
        self.authenticated = bool(AUTHENTICATED.search(sf.text))
        self.peer_checked = bool(re.search(r"(?i)\.verify\(|\.sign\(|x509|certificate|pinned|known_hosts|mlkem", sf.text))
        self.safe_loaders: set[str] = set()  # classes in the file that inherit from a safe YAML loader

    # --- helpers ---
    def add(self, rule: str, node: ast.AST, **kw) -> None:
        self.found.append(make(rule, self.sf, node.lineno, **kw))

    def name(self, node: ast.AST) -> str:
        """Full name of an `a.b.c` expression, resolving the module's imports."""
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return "." + ".".join(reversed(parts)) if parts else ""
        parts.append(self.imports.get(node.id, node.id))
        full = ".".join(reversed(parts))
        return "Crypto." + full.removeprefix("Cryptodome.") if full.startswith("Cryptodome.") else full

    def values(self, node: ast.expr) -> list[ast.expr]:
        """A local name is replaced with what was assigned to it in the same function or module."""
        if isinstance(node, ast.Name):
            for scope in reversed(self.scopes):
                if node.id in scope:
                    return scope[node.id]
        return [node]

    def dynamic(self, node: ast.expr) -> str | None:
        """Initial literal text of a string built at runtime, or None if it is constant or not a string."""
        for value in self.values(node):
            if isinstance(value, ast.JoinedStr):
                variables = [v.value for v in value.values if isinstance(v, ast.FormattedValue)]
                # Interpolating module constants (NAMES_LIKE_THIS) does not introduce external data.
                if any(not (isinstance(v, ast.Name) and v.id.isupper()) for v in variables):
                    return "".join(v.value if isinstance(v, ast.Constant) else "?" for v in value.values)
            elif isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Mod)):
                texts = _strings(value)
                if texts and any(isinstance(n, (ast.Name, ast.Call, ast.Attribute, ast.Subscript)) for n in ast.walk(value)):
                    return texts[0]
            elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format"
                  and isinstance(value.func.value, ast.Constant) and isinstance(value.func.value.value, str)):
                return value.func.value.value
        return None

    def fixed(self, node: ast.expr | None) -> bool:
        """The value is always the same: a literal, or a repetition or concatenation of literals."""
        def literal(n: ast.expr, depth: int = 0) -> bool:
            if isinstance(n, ast.Constant):
                return n.value is not None
            if isinstance(n, ast.BinOp):
                return literal(n.left, depth) and literal(n.right, depth)
            if isinstance(n, ast.Name) and depth < 3:
                values = self.values(n)
                return values != [n] and all(literal(v, depth + 1) for v in values)
            return isinstance(n, ast.Call) and self.name(n.func) == "bytes" and all(isinstance(a, ast.Constant) for a in n.args) and bool(n.args)
        return node is not None and literal(node)

    def local(self, name: str) -> bool:
        """The name belongs to the function that is being read, in any way: a parameter, a loop, an `except`..."""
        if not self.bodies:
            return False
        return any(name in (getattr(n, "arg", None), getattr(n, "name", None), getattr(n, "rest", None)) or isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load)
                   for n in ast.walk(self.bodies[-1]) if not isinstance(n, ast.keyword))

    def settled(self, node: ast.Name) -> list[ast.expr] | None:
        """All the values that a local name can have, or None if something else can change it: in doubt, it can."""
        if not self.bodies or node.id not in self.scopes[-1]:
            return None
        values, written, read = self.scopes[-1][node.id], 0, 0
        for n in ast.walk(self.bodies[-1]):
            if isinstance(n, ast.Name) and n.id == node.id:
                read += isinstance(n.ctx, ast.Load)
                written += not isinstance(n.ctx, ast.Load)
            elif not isinstance(n, ast.keyword) and node.id in (getattr(n, "arg", None), getattr(n, "name", None), getattr(n, "rest", None)):
                return None  # a parameter, an `except ... as`, a `case`
            elif isinstance(n, (ast.Global, ast.Nonlocal)) and node.id in n.names:
                return None
        # A text never changes, but a list can be filled from any other place where its name is used.
        fillable = any(not isinstance(v, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Call))
                       or isinstance(v, ast.BinOp) and not isinstance(v.op, ast.Mod) and any(isinstance(n, (ast.List, ast.ListComp)) for n in ast.walk(v)) for v in values)
        if written != len(values) or fillable and read > 1:
            return None
        return values

    def from_file(self, node: ast.expr, depth: int = 0) -> bool:
        """It is the content of a file of this machine, whose path does not seem to be chosen by a user."""
        if depth > 6:
            return False
        if isinstance(node, ast.Name):
            values = self.settled(node)
            return bool(values) and all(self.from_file(v, depth + 1) for v in values)
        if not isinstance(node, ast.Call):
            return False
        full = self.name(node.func)
        if full in {"open", "io.open", "gzip.open"} and node.args:
            path = node.args[0]
            return not self.from_request(path) and (not self.modules & _WEB or self.text_parts(path) == {"fixed"})
        if full in {"compile", "zlib.decompress", "gzip.decompress", "bz2.decompress"} and node.args:
            return self.from_file(node.args[0], depth + 1)
        return isinstance(node.func, ast.Attribute) and node.func.attr == "read" and self.from_file(node.func.value, depth + 1)

    def compiled(self, node: ast.expr) -> bool:
        """A parameter declared as code that is already compiled: the text was somewhere else."""
        args = self.bodies[-1].args if self.bodies else None
        return isinstance(node, ast.Name) and args is not None and any(
            a.arg == node.id and a.annotation is not None and self.name(a.annotation) in {"CodeType", "types.CodeType"} for a in [*args.posonlyargs, *args.args, *args.kwonlyargs])

    def grade(self, rule: str, node: ast.Call, source: ast.expr | None) -> None:
        """Code and pickles are HIGH unless it can be seen that they do not come from outside."""
        if source is not None and self.from_file(source):
            self.add(rule, node, severity="MEDIUM", note="Here it comes from a file of this machine: what matters is who can write that file.")
        elif rule == "INJ-EVAL" and source is not None and self.compiled(source):
            self.add(rule, node, severity="MEDIUM", note="Here the code arrives already compiled: check where its text comes from.")
        else:
            self.add(rule, node)

    def text_parts(self, node: ast.expr, depth: int = 0) -> set[str]:
        """What a text is made of: `fixed` text, `quoted` names, or `open` to anything. In doubt, it is open."""
        def all_of(nodes) -> set[str]:
            return set().union({"fixed"}, *(self.text_parts(n, depth + 1) for n in nodes))

        if depth > 12:
            return {"open"}
        if isinstance(node, ast.Constant):
            return {"fixed"}
        if isinstance(node, ast.JoinedStr):
            return all_of(v.value if isinstance(v, ast.FormattedValue) else v for v in node.values)
        if isinstance(node, (ast.Tuple, ast.List)):
            return all_of(node.elts)
        if isinstance(node, (ast.GeneratorExp, ast.ListComp)):
            return all_of([node.elt])
        if isinstance(node, ast.Dict):
            return all_of(node.values) if all(node.keys) else {"open"}
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return all_of((node.left, node.right))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):  # "?, " * len(ids)
            text = next((side for side in (node.left, node.right) if isinstance(side, ast.List) or isinstance(side, ast.Constant) and isinstance(side.value, str)), None)
            return self.text_parts(text, depth + 1) if text else {"open"}
        if isinstance(node, ast.IfExp):
            return all_of((node.body, node.orelse))
        if isinstance(node, ast.Name):
            values = self.settled(node)
            if values is None:
                return {"fixed"} if node.id.isupper() and not self.local(node.id) else {"open"}
            return all_of(values)
        if isinstance(node, ast.Call):
            attr = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if isinstance(node.func, ast.Name) and attr in {"int", "len"}:
                return {"fixed"}
            if attr in {"quote_name", "quote_ident", "quote_identifier", "escape_identifier"}:
                return {"quoted"}
            if attr == "format" and isinstance(node.func, ast.Attribute):
                return all_of([node.func.value, *node.args, *(k.value for k in node.keywords)]) if all(k.arg for k in node.keywords) else {"open"}
            if attr == "join" and isinstance(node.func, ast.Attribute) and len(node.args) == 1:
                return all_of((node.func.value, node.args[0]))
        return {"open"}

    def from_request(self, node: ast.AST, depth: int = 0) -> bool:
        """The value comes from the HTTP request, directly or through local variables."""
        for n in ast.walk(node):
            if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.value, ast.Name) and _REQUEST.match(n.value.id):
                return True
            if isinstance(n, ast.Name) and depth < 4:
                values = self.values(n)
                if values != [n] and any(self.from_request(v, depth + 1) for v in values):
                    return True
        return False

    # --- structure ---
    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.modules.add(a.name.split(".")[0])
            if a.asname:
                self.imports[a.asname] = a.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and not node.level:
            self.modules.add(node.module.split(".")[0])
            for a in node.names:
                self.imports[a.asname or a.name] = f"{node.module}.{a.name}"

    def _function(self, node) -> None:
        self.scopes.append({})
        self.functions.append(node.name)
        self.bodies.append(node)
        a = node.args
        self.params.append({x.arg for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]} - {"self", "cls"})
        self.generic_visit(node)
        self.params.pop()
        self.bodies.pop()
        self.functions.pop()
        self.scopes.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = _function

    def _with(self, node) -> None:
        for item in node.items:
            if isinstance(item.optional_vars, ast.Name):
                self.scopes[-1].setdefault(item.optional_vars.id, []).append(item.context_expr)
        self.generic_visit(node)

    visit_With = visit_AsyncWith = _with

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.scopes[-1].setdefault(target.id, []).append(node.value)
            self._assigned(target, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            if isinstance(node.target, ast.Name):
                self.scopes[-1].setdefault(node.target.id, []).append(node.value)
            self._assigned(node.target, node.value, node)
        self.generic_visit(node)

    def _assigned(self, target: ast.expr, value: ast.expr, node: ast.AST) -> None:
        attr = target.attr if isinstance(target, ast.Attribute) else target.id if isinstance(target, ast.Name) else ""
        if attr == "check_hostname" and _is_false(value):
            self.add("CRY-TLS-VERIFY", node)
        elif attr == "verify_mode" and self.name(value).endswith("CERT_NONE"):
            self.add("CRY-TLS-VERIFY", node)
        elif attr == "verify" and isinstance(target, ast.Attribute) and _is_false(value) and "requests" in self.modules:
            self.add("CRY-TLS-VERIFY", node)
        elif attr == "minimum_version" and self.name(value).endswith((".TLSv1", ".TLSv1_1", ".SSLv3")):
            self.add("CRY-TLS-OLD", node)
        elif attr == "maximum_version" and self.name(value).endswith((".TLSv1", ".TLSv1_1", ".TLSv1_2")):
            self.add("PQC-TLS", node, crypto=CryptoUse(algorithm="ECDH", usage=C))
        elif attr == "DEBUG" and _is_true(value) and "settings" in self.sf.path:
            self.add("CFG-DEBUG", node)
        if re.fullmatch(r"(?i)(?:shell_?)?(?:command|cmd)(?:_?line)?", attr) and self.modules & _WEB and isinstance(value, ast.JoinedStr):
            if any(isinstance(v, ast.Name) and v.id in self.params[-1] for v in _values_in(value)):
                self.add("INJ-CMD", node, severity="MEDIUM", confidence=0.6, note="The string is built here; check where it is executed.")
        if self.ai and _PROMPT_VAR.search(attr):
            self._prompt(value, node)
        if self.ai and re.fullmatch(r"(?i)\w*tools?", attr) and isinstance(value, (ast.Dict, ast.List, ast.Tuple)):
            items = [*(k for k in value.keys if k), *value.values] if isinstance(value, ast.Dict) else value.elts
            names = {n for i in items for n in [i.value if isinstance(i, ast.Constant) and isinstance(i.value, str) else _last(i)] if _ACTING_TOOL.match(n)}
            if names:
                self.add("AI-AGENCY", node, note="Tools: " + ", ".join(sorted(names)[:6]) + ".")

    def _prompt(self, value: ast.expr, node: ast.AST) -> None:
        parts = [x for j in ast.walk(value) if isinstance(j, ast.JoinedStr) for x in _values_in(j)]
        if any(_PROMPT_SECRET.search(_last(p)) for p in parts):
            self.add("AI-SECRET", node)
        elif any(isinstance(p, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) and not _last(p).isupper() for p in parts):
            self.add("AI-INJECTION", node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left, right = node.left, node.comparators[0]
            if not isinstance(left, ast.Constant) and not isinstance(right, ast.Constant) and self.functions:
                hexdigest = any(isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr in {"hexdigest", "digest"}
                                and "hmac" in ast.unparse(x) for x in (left, right))
                if hexdigest or self._secret_comparison(left, right):
                    self.add("CRY-TIMING", node)
        self.generic_visit(node)

    @staticmethod
    def _secret_comparison(left: ast.expr, right: ast.expr) -> bool:
        names = [_last(left), _last(right)]
        # Constants (Type.DIGEST), flags (verify_signature) and `self.x == other.x` are not checks of a credential.
        if any(n.isupper() and len(n) > 1 for n in names) or names[0] == names[1]:
            return False
        for name, x in zip(names, (left, right)):
            if _COMPARED.search(name) and not name.lower().startswith(("verify", "check", "is_", "has_", "auth_type")):
                # A password held by an object is usually configuration; one that arrives as an argument is a login.
                if "passw" not in name.lower() or isinstance(x, ast.Name):
                    return True
        return False

    def visit_Assert(self, node: ast.Assert) -> None:
        """Assertions check the program, not whoever is asking."""

    def visit_For(self, node: ast.For) -> None:
        """A handwritten comparison that leaves at the first difference."""
        if (isinstance(node.iter, ast.Call) and self.name(node.iter.func) == "zip" and self.functions
                and re.search(r"(?i)equal|compare|verify|check|match", self.functions[-1])
                and any(isinstance(n, ast.If) and isinstance(n.test, ast.Compare) and isinstance(n.test.ops[0], ast.NotEq)
                        and isinstance(n.body[-1], ast.Return) and _is_false(n.body[-1].value) for n in node.body)):
            self.add("CRY-TIMING", node)
        self.generic_visit(node)

    def visit_If(self, node: ast.If) -> None:
        """`if header["alg"] == "none"` is only a problem if that branch accepts the token."""
        t = node.test
        if (isinstance(t, ast.Compare) and len(t.ops) == 1 and isinstance(t.ops[0], ast.Eq)
                and "none" in [s.lower() for x in (t.left, *t.comparators) for s in _strings(x) if isinstance(x, ast.Constant)]
                and re.search(r"\balg\b", ast.unparse(t))):
            last = node.body[-1]
            if isinstance(last, ast.Return) and last.value is not None and not (isinstance(last.value, ast.Constant) and not last.value.value):
                self.add("CRY-JWT-ALG", node)
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if isinstance(node.value, ast.JoinedStr):
            text = "".join(v.value for v in node.value.values if isinstance(v, ast.Constant))
            if _HTML.search(text) and any(isinstance(v, ast.Name) and v.id in self.params[-1] for v in _values_in(node.value)):
                self.add("INJ-HTML", node)
        self.generic_visit(node)

    # --- calls and references ---
    def visit_Attribute(self, node: ast.Attribute) -> None:
        full = self.name(node)
        if full.startswith("ssl.PROTOCOL_"):
            if node.attr in _OLD_TLS:
                self.add("CRY-TLS-OLD", node)
            elif node.attr == "PROTOCOL_TLSv1_2":
                self.add("PQC-TLS", node, crypto=CryptoUse(algorithm="ECDH", usage=C))
        elif full in _ECB:
            self.found.append(crypto_finding(self.sf, node.lineno, "AES-ECB", C))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        full = self.name(node.func)
        attr = full.rsplit(".", 1)[-1]
        self._crypto_call(node, full, attr)
        self._tls_call(node, full, attr)
        self._injection_call(node, full, attr)
        self._random_call(node, full)
        self._misuse_call(node, full, attr)
        self._privacy_call(node, full, attr)
        if attr == "run" and _is_true(_kw(node, "debug")) and self.modules & {"flask", "quart"}:
            self.add("CFG-DEBUG", node)
        self.generic_visit(node)

    def _crypto_call(self, node: ast.Call, full: str, attr: str) -> None:
        if full in _FAST_HASHES and any(re.search(r"(?i)passw|contrase|clave_usuario", ast.unparse(a)) for a in node.args):
            self.add("CRY-PWHASH", node)
            return
        if full == "hashlib.new" and node.args:
            algo = canonical((_strings(node.args[0]) or [""])[0])
            if algo and not _is_false(_kw(node, "usedforsecurity")):
                self.found.append(crypto_finding(self.sf, node.lineno, algo, "integrity"))
            return
        if attr in {"encode", "decode"} and self.modules & {"jwt", "jose", "authlib"}:
            self._jwt_call(node)
        known = CALLS.get(full)
        if known is None or _is_false(_kw(node, "usedforsecurity")):
            return
        size = curve = None
        if known[0] == "RSA":
            for value in [_kw(node, "key_size"), _kw(node, "bits"), *node.args]:
                for v in self.values(value) if value is not None else []:
                    if isinstance(v, ast.Constant) and type(v.value) is int and v.value >= 512 and v.value != 65537:
                        size = v.value
        elif known[0] == "EC" and node.args:
            curve = ast.unparse(node.args[0]).split(".")[-1].strip("()")
        self.found.append(crypto_finding(self.sf, node.lineno, *known, key_size=size, curve=curve))

    def _jwt_call(self, node: ast.Call) -> None:
        options = _kw(node, "options")
        if isinstance(options, ast.Dict) and any(
            isinstance(k, ast.Constant) and k.value == "verify_signature" and _is_false(v)
            for k, v in zip(options.keys, options.values)
        ) or _is_false(_kw(node, "verify")):
            self.add("CRY-JWT-VERIFY", node)
        candidates = [_kw(node, "algorithm"), _kw(node, "algorithms"), *node.args[2:]]
        names = {s for c in candidates if c is not None for v in self.values(c) for s in _strings(v)}
        if any(re.fullmatch(r"(RS|PS)\d{3}", n) for n in names):
            self.found.append(crypto_finding(self.sf, node.lineno, "RSA-Signature", A))
        if any(re.fullmatch(r"ES\d{3}K?", n) for n in names):
            self.found.append(crypto_finding(self.sf, node.lineno, "ECDSA", A))
        if "EdDSA" in names:
            self.found.append(crypto_finding(self.sf, node.lineno, "Ed25519", A))
        if any(n.lower() == "none" for n in names):
            self.add("CRY-JWT-VERIFY", node)

    def _tls_call(self, node: ast.Call, full: str, attr: str) -> None:
        if full == "ssl._create_unverified_context":
            self.add("CRY-TLS-VERIFY", node)
        elif attr in _HTTP_VERBS and _is_false(_kw(node, "verify")) and self.modules & {"requests", "httpx"}:
            self.add("CRY-TLS-VERIFY", node)
        elif attr == "set_ecdh_curve":
            self.add("PQC-TLS", node, crypto=CryptoUse(algorithm="ECDH", usage=C))

    def _injection_call(self, node: ast.Call, full: str, attr: str) -> None:
        first = node.args[0] if node.args else None
        if attr in {"execute", "executemany", "executescript", "raw", "text"} and first is not None:
            text = self.dynamic(first)
            parts = self.text_parts(first) if text and _SQL.match(text) else set()
            if parts and ("open" in parts or self.from_request(first)):
                self.add("INJ-SQL", node)
            elif "quoted" in parts:
                self.add("INJ-SQL", node, severity="LOW", confidence=0.4, note="Here only names of tables or columns are inserted, and they are quoted: check that a user cannot choose them.")
        if full in {"os.system", "os.popen"} and first is not None and not self._constant(first):
            self.add("INJ-CMD", node)
        elif full in _SUBPROCESS and first is not None:
            shell = _is_true(_kw(node, "shell")) or full.endswith("output") and "get" in full
            if shell and not self._constant(first):
                self.add("INJ-CMD", node)
        elif full in {"eval", "exec"} and first is not None and not self._constant(first):
            self.grade("INJ-EVAL", node, first)
        elif full in _PICKLE:
            # pickle.loads(pickle.dumps(x)) is a local copy: there is no external data.
            if not (isinstance(first, ast.Call) and self.name(first.func).endswith(".dumps")):
                self.grade("INJ-DESER", node, first)
        elif full in {"yaml.load", "yaml.load_all"}:
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            name = self.name(loader) if loader is not None else ""
            if "Safe" not in name and name not in self.safe_loaders:
                self.add("INJ-YAML", node, severity="MEDIUM" if "FullLoader" in name else None)
        elif full in {"yaml.unsafe_load", "yaml.full_load"}:
            self.add("INJ-YAML", node, severity="MEDIUM" if attr == "full_load" else None)
        elif (full in _TEMPLATES or attr == "from_string" and self.modules & {"jinja2", "flask", "django", "mako"}) and first is not None and (
                self.dynamic(first) is not None and "open" in self.text_parts(first) or self.from_request(first)):
            sandbox = any(name.startswith("jinja2.sandbox") for name in self.imports.values())
            self.add("INJ-TEMPLATE", node, severity="MEDIUM" if sandbox else "CRITICAL" if self.from_request(first) else None)
        elif attr == "extractall" and "tarfile" in self.modules and _kw(node, "filter") is None and "zipfile" not in self.modules:
            self.add("INJ-PATH", node)

    def _misuse_call(self, node: ast.Call, full: str, attr: str) -> None:
        """The primitive is sound and the way it is used is not."""
        first = node.args[0] if node.args else None
        mode = full.removeprefix(_MODES) if full.startswith(_MODES) else ""
        if full in {"Crypto.Cipher.AES.new", "Crypto.Cipher.ChaCha20.new", "Crypto.Cipher.ChaCha20_Poly1305.new"}:
            mode = next((n.attr.removeprefix("MODE_") for a in node.args[1:2] for n in [a] if isinstance(n, ast.Attribute)), "")
            nonce = _kw(node, "nonce") or _kw(node, "iv") or _kw(node, "IV") or (node.args[2] if len(node.args) > 2 else None)
        elif full in _NONCE_MODES:
            nonce = first
        elif attr == "encrypt" and isinstance(node.func, ast.Attribute) and len(node.args) == 3 and "cryptography" in self.modules:
            nonce = first  # AESGCM(key).encrypt(nonce, data, aad)
        else:
            nonce = None
        if self.fixed(nonce):
            self.add("CRY-NONCE", node)
        if attr == "exchange" and node.args and isinstance(node.func, ast.Attribute) and "cryptography" in self.modules and not self.peer_checked:
            self.add("CRY-DH-AUTH", node)
        if mode in {"CBC", "CTR"} and not self.authenticated:
            self.add("CRY-UNAUTH", node)
        if isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add) and _HASH_CALL.search(attr):
            left = _values_in(first)[0]
            # H(key || x) is also used to derive keys; only where a tag is made or checked is it a MAC.
            around = " ".join(self.functions[-1:])
            if "secret" in _last(left).lower() or _MAC_KEY.search(_last(left)) and re.search(r"(?i)mac|sign|tag|auth|verif", around):
                self.add("CRY-MAC", node)
        if attr == "decode" and self.modules & {"jwt", "jose"}:
            algorithms = _kw(node, "algorithms")
            if algorithms is not None and re.search(r"""['"]alg['"]""", " ".join(ast.unparse(v) for v in self.values(algorithms))):
                self.add("CRY-JWT-ALG", node)
        if attr == "set_cookie" and first is not None and re.search(r"(?i)sess|token|auth|sid", " ".join(_strings(first) or [_last(first)])):
            if not (_is_true(_kw(node, "httponly")) and _is_true(_kw(node, "secure"))):
                self.add("AUTH-COOKIE", node)
        if full in _FETCH:
            if first is not None and self.from_request(first):
                self.add("INJ-SSRF", node)
            if full.startswith("requests.") and _kw(node, "timeout") is None and not any(k.arg is None for k in node.keywords):
                self.add("AVL-TIMEOUT", node)

    def _privacy_call(self, node: ast.Call, full: str, attr: str) -> None:
        if full in _FAST_HASHES and any(_IDENTIFIER.match(_last(v)) for a in node.args for v in _values_in(a)):
            self.add("PRI-PSEUDO", node)
        logs = attr in {"debug", "info", "warning", "error", "critical", "exception"} and re.search(r"(?i)(?:^|\.)(?:logging|_?log|_?logger)\.", full)
        if logs and any(_PRIVATE.match(_last(v)) for a in node.args for v in _values_in(a)):
            self.add("PRI-LOG", node)

    def _constant(self, node: ast.expr) -> bool:
        return all(isinstance(v, ast.Constant) or (isinstance(v, (ast.List, ast.Tuple)) and
                   all(isinstance(e, ast.Constant) for e in v.elts)) for v in self.values(node))

    def _random_call(self, node: ast.Call, full: str) -> None:
        if not re.fullmatch(r"random\.(choice|choices|randint|random|randrange|getrandbits|sample|randbytes)", full):
            return
        line = self.sf.text.split("\n")[node.lineno - 1]
        target = re.match(r"\s*([\w.]+)\s*(?::[^=]+)?=[^=]", line)
        context = (target.group(1) if target else "") + " " + (self.functions[-1] if self.functions else "")
        if _SECRET_VAR.search(context):
            self.add("CRY-RANDOM", node)


def scan_python(sf: SourceFile) -> Iterator[CodeFinding]:
    try:
        tree = ast.parse(sf.text)
    except (SyntaxError, ValueError, RecursionError):
        return
    visitor = _Visitor(sf)
    # Imports first: they may be inside functions or after the use.
    nodes = [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom, ast.ClassDef))]
    for node in nodes:
        if isinstance(node, ast.Import):
            visitor.visit_Import(node)
        elif isinstance(node, ast.ImportFrom):
            visitor.visit_ImportFrom(node)
    for node in nodes:
        if isinstance(node, ast.ClassDef) and any("Safe" in visitor.name(b) and "Loader" in visitor.name(b) for b in node.bases):
            visitor.safe_loaders.add(node.name)
    try:
        visitor.visit(tree)
    except RecursionError:
        pass
    yield from visitor.found
