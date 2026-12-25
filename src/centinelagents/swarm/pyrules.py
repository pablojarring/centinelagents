"""Reglas para Python sobre el AST: resuelve imports y alias, e ignora comentarios y cadenas."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from .catalog import canonical
from .models import CodeFinding, CryptoUse, SourceFile, Usage
from .rules import crypto_finding, make

_ASYM = "cryptography.hazmat.primitives.asymmetric."
_SECRET_VAR = re.compile(r"(?i)(token|secret|passw|nonce|otp|salt|session_?id|api_?key)")
_SQL = re.compile(r"(?i)^\s*(select\s|insert\s+into\s|update\s|delete\s+from\s|drop\s|alter\s|create\s|with\s+\w+\s+as\s)")
C, A, U = "confidencialidad", "autenticidad", "indeterminado"

# Llamadas con significado criptográfico fijo: nombre completo -> (algoritmo, uso)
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
    _ASYM + "padding.PSS": ("RSA-Firma", A),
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
    "Crypto.Signature.pkcs1_15.new": ("RSA-Firma", A),
    "Crypto.Signature.PKCS1_v1_5.new": ("RSA-Firma", A),
    "Crypto.Signature.pss.new": ("RSA-Firma", A),
    "Crypto.Signature.DSS.new": ("ECDSA", A),
    "Crypto.Signature.eddsa.new": ("Ed25519", A),
    "Crypto.Cipher.DES.new": ("DES", C),
    "Crypto.Cipher.DES3.new": ("3DES", C),
    "Crypto.Cipher.ARC2.new": ("RC2", C),
    "Crypto.Cipher.ARC4.new": ("RC4", C),
    "Crypto.Cipher.Blowfish.new": ("Blowfish", C),
    "Crypto.Hash.MD5.new": ("MD5", "integridad"),
    "Crypto.Hash.SHA1.new": ("SHA-1", "integridad"),
    "rsa.newkeys": ("RSA", U),
    "rsa.encrypt": ("RSA-PKCS1v15", C),
    "rsa.decrypt": ("RSA-PKCS1v15", C),
    "rsa.sign": ("RSA-Firma", A),
    "rsa.verify": ("RSA-Firma", A),
    "ecdsa.SigningKey.generate": ("ECDSA", A),
    "nacl.public.PrivateKey.generate": ("X25519", C),
    "nacl.public.Box": ("X25519", C),
    "nacl.public.SealedBox": ("X25519", C),
    "nacl.signing.SigningKey.generate": ("Ed25519", A),
    "paramiko.RSAKey.generate": ("RSA-Firma", A),
    "paramiko.ECDSAKey.generate": ("ECDSA", A),
    "hashlib.md5": ("MD5", "integridad"),
    "hashlib.sha1": ("SHA-1", "integridad"),
    "hashlib.sha256": ("SHA-256", "integridad"),
    "hashlib.sha384": ("SHA-384", "integridad"),
    "hashlib.sha512": ("SHA-512", "integridad"),
    "cryptography.hazmat.primitives.hashes.MD5": ("MD5", "integridad"),
    "cryptography.hazmat.primitives.hashes.SHA1": ("SHA-1", "integridad"),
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


def _kw(node: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in node.keywords if k.arg == name), None)


def _is_false(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _strings(node: ast.expr | None) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)] if node else []


class _Visitor(ast.NodeVisitor):
    def __init__(self, sf: SourceFile):
        self.sf = sf
        self.found: list[CodeFinding] = []
        self.imports: dict[str, str] = {}
        self.modules: set[str] = set()
        self.scopes: list[dict[str, list[ast.expr]]] = [{}]
        self.functions: list[str] = []
        self.safe_loaders: set[str] = set()  # clases del archivo que heredan de un cargador YAML seguro

    # --- utilidades ---
    def add(self, rule: str, node: ast.AST, **kw) -> None:
        self.found.append(make(rule, self.sf, node.lineno, **kw))

    def name(self, node: ast.AST) -> str:
        """Nombre completo de una expresión `a.b.c`, resolviendo los imports del módulo."""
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
        """Un nombre local se sustituye por lo que se le asignó en la misma función o módulo."""
        if isinstance(node, ast.Name):
            for scope in reversed(self.scopes):
                if node.id in scope:
                    return scope[node.id]
        return [node]

    def dynamic(self, node: ast.expr) -> str | None:
        """Texto literal inicial de una cadena construida en ejecución, o None si es constante o no es cadena."""
        for value in self.values(node):
            if isinstance(value, ast.JoinedStr):
                variables = [v.value for v in value.values if isinstance(v, ast.FormattedValue)]
                # Interpolar constantes del módulo (NOMBRES_ASI) no introduce datos externos.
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

    # --- estructura ---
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
        self.generic_visit(node)
        self.functions.pop()
        self.scopes.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = _function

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

    # --- llamadas y referencias ---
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
                self.found.append(crypto_finding(self.sf, node.lineno, algo, "integridad"))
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
            self.found.append(crypto_finding(self.sf, node.lineno, "RSA-Firma", A))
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
            if text and _SQL.match(text):
                self.add("INJ-SQL", node)
        if full in {"os.system", "os.popen"} and first is not None and not self._constant(first):
            self.add("INJ-CMD", node)
        elif full in _SUBPROCESS and first is not None:
            shell = _is_true(_kw(node, "shell")) or full.endswith("output") and "get" in full
            if shell and not self._constant(first):
                self.add("INJ-CMD", node)
        elif full in {"eval", "exec"} and first is not None and not self._constant(first):
            self.add("INJ-EVAL", node)
        elif full in _PICKLE:
            # pickle.loads(pickle.dumps(x)) es una copia local: no hay datos externos.
            if not (isinstance(first, ast.Call) and self.name(first.func).endswith(".dumps")):
                self.add("INJ-DESER", node)
        elif full in {"yaml.load", "yaml.load_all"}:
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            name = self.name(loader) if loader is not None else ""
            if "Safe" not in name and name not in self.safe_loaders:
                self.add("INJ-YAML", node, severity="MEDIUM" if "FullLoader" in name else None)
        elif full in {"yaml.unsafe_load", "yaml.full_load"}:
            self.add("INJ-YAML", node, severity="MEDIUM" if attr == "full_load" else None)
        elif full == "flask.render_template_string" and first is not None and self.dynamic(first):
            self.add("INJ-HTML", node, severity="HIGH")
        elif attr == "extractall" and "tarfile" in self.modules and _kw(node, "filter") is None and "zipfile" not in self.modules:
            self.add("INJ-PATH", node)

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
    # Los imports primero: pueden estar dentro de funciones o después del uso.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            visitor.visit_Import(node)
        elif isinstance(node, ast.ImportFrom):
            visitor.visit_ImportFrom(node)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and any("Safe" in visitor.name(b) and "Loader" in visitor.name(b) for b in node.bases):
            visitor.safe_loaders.add(node.name)
    try:
        visitor.visit(tree)
    except RecursionError:
        pass
    yield from visitor.found
