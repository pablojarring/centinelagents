import json

import pytest

from centinelagents.swarm.inventory import collect, is_test_path, language_of
from centinelagents.swarm.models import SourceFile
from centinelagents.swarm.rules import redact, redact_message, scan_file, shared_primes

FAKE_TOKEN = "ghp_" + "a1B2c3D4e5F6" * 3  # built at runtime so it does not look like a real credential


def rules(path, text):
    return [f.rule for f in scan_file(SourceFile(path=path, lang=language_of(path), text=text)) if f.severity != "INFO"]


@pytest.mark.parametrize("path, code, expected", [
    # Python: aliases and imports
    ("a.py", "from cryptography.hazmat.primitives.asymmetric import rsa as r\nk = r.generate_private_key(65537, 2048)", "PQC-KEY"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric import ec\ns = k.exchange(ec.ECDH(), pub)", "PQC-KEX"),
    ("a.py", "import jwt\njwt.encode(p, k, algorithm='RS256')", "PQC-SIG"),
    ("a.py", "import jwt\njwt.decode(t, options={'verify_signature': False})", "CRY-JWT-VERIFY"),
    ("a.py", "from Cryptodome.Cipher import AES\nAES.new(k, AES.MODE_ECB)", "CRY-ECB"),
    ("a.py", "from hashlib import md5\nmd5(b'x')", "CRY-HASH"),
    ("a.py", "import hashlib\nhashlib.sha256(password.encode())", "CRY-PWHASH"),
    ("a.py", "import random\ntoken = ''.join(random.choice(a) for _ in r)", "CRY-RANDOM"),
    ("a.py", "import ssl\nctx.maximum_version = ssl.TLSVersion.TLSv1_2", "PQC-TLS"),
    ("a.py", "import requests\nrequests.get(u, verify=False)", "CRY-TLS-VERIFY"),
    ("a.py", "def f(c, n):\n    q = f\"SELECT * FROM t WHERE n = '{n}'\"\n    c.execute(q)", "INJ-SQL"),
    ("a.py", "import subprocess as sp\ndef f(x):\n    sp.run('ls ' + x, shell=True)", "INJ-CMD"),
    ("a.py", "import yaml\nyaml.load(f)", "INJ-YAML"),
    ("a.py", "import pickle\npickle.loads(d)", "INJ-DESER"),
    # Other languages
    ("a.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", "PQC-KEY"),
    ("a.ts", "const e = crypto.createECDH('secp256k1')", "PQC-KEX"),
    ("a.js", "db.query(`SELECT * FROM u WHERE id = ${id}`)", "INJ-SQL"),
    ("a.js", "new https.Agent({ rejectUnauthorized: false })", "CRY-TLS-VERIFY"),
    ("A.java", 'KeyAgreement.getInstance("ECDH")', "PQC-KEX"),
    ("A.java", 'Signature.getInstance("SHA256withRSA")', "PQC-SIG"),
    ("A.java", 'Cipher.getInstance("AES")', "CRY-ECB"),
    ("a.go", "k, _ := ecdh.P256().GenerateKey(r)", "PQC-KEX"),
    ("a.go", "c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}", "PQC-TLS"),
    ("a.go", "db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE a=%s\", a))", "INJ-SQL"),
    ("a.rs", "let k = RsaPrivateKey::new(&mut rng, 2048)?;", "PQC-KEY"),
    ("a.cs", "using var e = ECDiffieHellman.Create();", "PQC-KEX"),
    ("a.php", "openssl_public_encrypt($d, $out, $k);", "PQC-KEX"),
    ("a.c", "ECDH_compute_key(s, n, p, k, NULL);", "PQC-KEX"),
    ("nginx.conf", "ssl_protocols TLSv1.2;", "PQC-TLS"),
    ("nginx.conf", "  ssl_protocols TLSv1 TLSv1.2 TLSv1.3;", "CRY-TLS-OLD"),
    ("nginx.conf", "ssl_ecdh_curve X25519:prime256v1;", "PQC-TLS"),
    ("sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256", "PQC-SSH"),
    ("requirements.txt", "cryptography==42.0.5", "PQC-DEP"),
    ("go.mod", "module x\n\ngo 1.21\n", "PQC-DEP"),
    ("Dockerfile", "FROM python:3.12\nCMD x", "CFG-DOCKER-ROOT"),
    (".github/workflows/a.yml", "jobs:\n  a:\n    steps:\n      - run: |\n          echo ${{ github.event.issue.title }}\n", "CFG-GHA-INJ"),
    ("a.py", f"T = '{FAKE_TOKEN}'", "SEC-TOKEN"),
    ("a.pem", "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEA0123456789abcdef\n-----END", "SEC-KEY"),
    (".env", "DB_PASSWORD=hunter2-Zk39x", "SEC-PASSWORD"),
])
def test_detects(path, code, expected):
    assert expected in rules(path, code)


COMPOSE_ACTION = "jobs:\n  a:\n    steps:\n      - uses: "


@pytest.mark.parametrize("path, code, expected", [
    ("a.py", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nn = b'0' * 12\nAESGCM(k).encrypt(n, d, None)", "CRY-NONCE"),
    ("a.py", "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_CBC, iv=b'1234567890123456')", "CRY-UNAUTH"),
    ("a.py", "import hashlib\nt = hashlib.sha256(secret + msg).hexdigest()", "CRY-MAC"),
    ("a.py", "def login(user, api_key):\n    return stored[user] == api_key", "CRY-TIMING"),
    ("a.py", "def equal(a, b):\n    for x, y in zip(a, b):\n        if x != y:\n            return False\n    return True", "CRY-TIMING"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\ns = k.exchange(peer)", "CRY-DH-AUTH"),
    ("a.py", "def f(h, p):\n    if h.get('alg') == 'none':\n        return p\n    return None", "CRY-JWT-ALG"),
    ("a.py", "def f(r):\n    r.set_cookie('session', v, httponly=True)", "AUTH-COOKIE"),
    ("a.py", "import requests\ndef f(request):\n    u = request.args['u']\n    return requests.get(u, timeout=3)", "INJ-SSRF"),
    ("a.py", "def f(name):\n    return f'<h1>Hello {name}</h1>'", "INJ-HTML"),
    ("a.py", "import http.server\ndef f(host):\n    command = f'ping {host}'", "INJ-CMD"),
    ("a.py", "import openai\nSYSTEM_PROMPT = f'You are a bot. The code is {API_KEY}'", "AI-SECRET"),
    ("a.py", "import openai\ndef f(page):\n    prompt = f'Summarize: {page}'", "AI-INJECTION"),
    ("a.py", "import openai\nTOOLS = {'send_email': send_email, 'search': search}", "AI-AGENCY"),
    ("a.py", "def f(user):\n    logger.info('login %s', user.password)", "PRI-LOG"),
    ("a.py", "import hashlib\nanon = hashlib.sha256(user.email.encode()).hexdigest()", "PRI-PSEUDO"),
    ("a.py", "import requests\nrequests.get('https://x.y')", "AVL-TIMEOUT"),
    ("a.js", "const c = crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12))", "CRY-NONCE"),
    ("a.js", "fetch(req.query.url)", "INJ-SSRF"),
    ("requirements.txt", "--extra-index-url https://pypi.acme.dev\nacme==1.0", "SUP-INDEX"),
    ("requirements.txt", "flask\nrequests>=2", "SUP-UNPINNED"),
    ("Dockerfile", "FROM python:3.12\nUSER app", "SUP-IMAGE"),
    (".github/workflows/a.yml", COMPOSE_ACTION + "acme/deploy@v3", "SUP-ACTION"),
])
def test_detects_misuse_of_good_tools(path, code, expected):
    assert expected in rules(path, code)


@pytest.mark.parametrize("path, code", [
    ("a.py", "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nn = os.urandom(12)\nAESGCM(k).encrypt(n, d, None)"),
    ("a.py", "import hmac, hashlib\ndef ok(sig, m):\n    return hmac.compare_digest(sig, hmac.new(secret, m, hashlib.sha256).hexdigest())"),
    ("a.py", "def derive(key, info):\n    return sha256(key + info)"),
    ("a.py", "class A:\n    def __eq__(self, other):\n        return self.password == other.password"),
    ("a.py", "def f(t):\n    if t == Type.DIGEST or t == AUTH_API_KEY:\n        return 1"),
    ("a.py", "def f(h, p):\n    if h.get('alg') == 'none':\n        raise ValueError\n    if h['alg'] == 'none':\n        return None"),
    ("a.py", "def f(r):\n    r.set_cookie('session', v, httponly=True, secure=True)\n    r.set_cookie('theme', v)"),
    ("a.py", "import html\ndef f(name):\n    return f'<h1>{html.escape(name)}</h1>'"),
    ("a.py", "def f(user):\n    logger.info('password changed for %s', user.id)"),
    ("a.py", "prompt = f'Continue? {answer}'"),
    ("a.js", "if (signature === false) {}\nif (apiKey === undefined) {}"),
    ("requirements.txt", "flask==3.0.1 --hash=sha256:aa\n-r base.txt"),
    ("Dockerfile", "FROM node:22@sha256:" + "a" * 64 + " AS build\nFROM build\nUSER app"),
    (".github/workflows/a.yml", COMPOSE_ACTION + "acme/deploy@" + "a" * 40 + "\n      - uses: actions/checkout@v4"),
])
def test_does_not_confuse_good_use_with_misuse(path, code):
    assert rules(path, code) == []


@pytest.mark.parametrize("name, reported", [("API_TOKEN", True), ("github_token", True), ("SLACK_BOT_TOKEN", True), ("db_password", True),
                                            ("token", False), ("next_page_token", False), ("sort_key", False), ("hmac_key", False)])
def test_what_looks_like_a_secret_is_always_hidden_but_only_reported_if_clear(name, reported):
    for path, text in (("a.py", f'{name} = "Zx81kQpLm92TtBvv"'), (".env.sample.conf", f"{name}=Zx81kQpLm92TtBvv")):
        assert "Zx81" not in redact(text, "python" if path == "a.py" else "conf")
        assert ("SEC-PASSWORD" in rules(path, text)) == reported


def test_error_messages_do_not_carry_secrets():
    for text in ("401: Bearer Zx81kQpLm92TtBvv is not valid", "API_TOKEN=Zx81kQpLm92TtBvv", "header 'Authorization': 'Basic Zx81kQpLm92TtBvv'", "wrong api key Zx81kQpLm92TtBvv"):
        assert "Zx81" not in redact_message(text)
    assert redact_message("Host key verification failed.") == "Host key verification failed."


def dataset(rows):
    return [(f.rule, f.explanation) for f in scan_file(SourceFile(path="d.json", lang="json", text=json.dumps(rows)))]


def test_measures_reidentification_without_showing_values():
    unique = [{"zip": f"9{i:04}", "yob": 1950 + i, "sex": "F", "diagnosis": "asthma"} for i in range(30)]
    [(rule, text)] = dataset(unique)
    assert rule == "PRI-REID" and "30 of 30" in text and "90001" not in text and "asthma" not in text
    # k-anonymous, but the whole group shares the diagnosis: belonging to it reveals it.
    same = [{"zip": "900**", "yob": "195*", "diagnosis": "asthma"}] * 15 + [{"zip": "901**", "yob": "196*", "diagnosis": "flu"}] * 15
    assert "k = 15" in dataset(same)[0][1]
    varied = [{"zip": "900**", "yob": "195*", "diagnosis": d} for d in ("asthma", "flu", "none") * 10]
    assert dataset(varied) == []
    assert dataset([{"name": "a", "email": "b"}] * 25)[0][0] == "PRI-DATASET"


def test_finds_rsa_keys_that_share_a_prime():
    p, q, r, s, t = (2**127 - 1, 2**107 - 1, 2**89 - 1, 2**521 - 1, 2**607 - 1)
    files = [SourceFile(path=f"{i}.json", lang="json", text=json.dumps({"n": n})) for i, n in enumerate([p * q, r * s, p * t])]
    assert [f.file for f in shared_primes(files)] == ["0.json", "2.json"]
    assert shared_primes(files[:2]) == []


@pytest.mark.parametrize("path, code", [
    ("a.py", "# rsa.generate_private_key()\nx = 'hashlib.md5(b)'"),
    ("a.py", "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)"),
    ("a.py", "def f(c, n):\n    c.execute('SELECT * FROM t WHERE n = ?', (n,))"),
    ("a.py", "TABLE = 't'\ndef f(c):\n    c.execute(f'SELECT * FROM {TABLE}')"),
    ("a.py", "import subprocess\ndef f(x):\n    subprocess.run(['ls', x])\n    subprocess.run('ls', shell=True)"),
    ("a.py", "import yaml\nclass L(yaml.SafeLoader): pass\nyaml.load(f, Loader=L)\nyaml.safe_load(f)"),
    ("a.py", "import random\ntoken = random.SystemRandom().choice(x)\ncolor = random.choice(y)"),
    ("a.py", "import pickle\nx = pickle.loads(pickle.dumps(y))"),
    ("a.js", "// createHash('md5')\n/* createECDH('x') */ const u = 'https://x.y';"),
    ("a.js", "db.query('SELECT * FROM u WHERE id = ?', [id])"),
    ("a.js", "/re/.exec(`a${b}`)"),
    ("A.java", 'Cipher.getInstance("AES/GCM/NoPadding")'),
    ("a.go", "c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}"),
    ("nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n# ssl_protocols TLSv1;"),
    ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256"),
    ("requirements.txt", "cryptography==48.0.0\ncryptography-vectors==1.0"),
    ("Dockerfile", "FROM python:3.12@sha256:" + "a" * 64 + "\nUSER app"),
    (".github/workflows/a.yml", "jobs:\n  a:\n    steps:\n      - env:\n          T: ${{ github.event.issue.title }}\n        run: echo \"$T\"\n"),
    (".env.example", "API_KEY=\nOTHER_API_KEY=\nDB_PASSWORD=changeme-please1"),
    ("a.py", "password = os.environ['DB_PASSWORD']\nPASSWORD_FIELD = 'user_password'"),
])
def test_does_not_flag(path, code):
    assert rules(path, code) == []


def test_usage_is_inferred_and_hybrids_are_not_alarms():
    base = "from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519, mlkem\nk = rsa.generate_private_key(65537, 1024)\n"
    assert "PQC-KEX" in rules("a.py", base + "p = padding.OAEP(None, None, None)")
    weak = [f for f in scan_file(SourceFile(path="a.py", lang="python", text=base)) if f.rule == "PQC-KEY"]
    assert weak[0].severity == "CRITICAL" and weak[0].crypto.key_size == 1024
    hybrid = scan_file(SourceFile(path="a.py", lang="python", text=(
        "from cryptography.hazmat.primitives.asymmetric import x25519, mlkem\n"
        "a = x25519.X25519PrivateKey.generate()\nb = mlkem.MLKEM768PrivateKey.generate()\n")))
    assert {f.severity for f in hybrid} == {"LOW", "INFO"}


def test_secrets_never_leave_the_file():
    text = f"x = 1\ntoken = '{FAKE_TOKEN}'\nurl = 'postgres://app:s3cr3tPass9@db/x'\n"
    clean = redact(text, "python")
    assert FAKE_TOKEN not in clean and "s3cr3tPass9" not in clean and clean.count("\n") == text.count("\n")
    for f in scan_file(SourceFile(path="a.py", lang="python", text=text)):
        assert FAKE_TOKEN not in f.model_dump_json() and "s3cr3tPass9" not in f.model_dump_json()


def test_inventory_skips_links_vendored_and_binary(tmp_path):
    repo = tmp_path / "repo"
    (repo / "node_modules" / "x").mkdir(parents=True)
    (repo / "node_modules" / "x" / "i.js").write_text("eval(a)")
    (repo / "ok.py").write_text("x = 1\r\n", newline="")
    (repo / "bin.py").write_bytes(b"\xff\xfe\x00")
    (tmp_path / "outside.py").write_text("secret = 1")
    (repo / "link.py").symlink_to(tmp_path / "outside.py")
    files, skipped = collect(repo)
    assert [f.path for f in files] == ["ok.py"] and files[0].text == "x = 1\r\n"
    assert "bin.py" in {s.where for s in skipped}
    assert is_test_path("tests/a.py") and is_test_path("src/a.test.ts") and not is_test_path("src/attestation.py")


@pytest.mark.parametrize("body, severity", [
    # only fixed text: the values travel apart
    ('marks = ", ".join("?" * len(ids))\n    c.execute(f"SELECT * FROM t WHERE id IN ({marks})", ids)', None),
    ('c.execute("SELECT * FROM t WHERE id IN (%s)" % ",".join(["%s"] * len(ids)), ids)', None),
    ('c.execute("SELECT * FROM t WHERE id IN ({})".format(", ".join("?" for _ in ids)), ids)', None),
    ('c.execute(f"SELECT * FROM t LIMIT {int(n)}")', None),
    # quoted names: still said, without alarm
    ('c.execute("SELECT * FROM %s" % quote_name(n))', "LOW"),
    ('t = ops.quote_name(n)\n    c.execute("SELECT * FROM " + t + " LIMIT 1")', "LOW"),
    ('c.execute("SELECT %s FROM t" % ", ".join(quote_name(i) for i in ids))', "LOW"),
    # anything else is as serious as always
    ('c.execute("SELECT * FROM %s WHERE a = \'%s\'" % (quote_name(n), n))', "HIGH"),
    ('c.execute("SELECT * FROM %s" % quote_name(request.args["t"]))', "HIGH"),
    ('t = quote_name(n)\n    t += n\n    c.execute("SELECT * FROM %s" % t)', "HIGH"),
    ('t = "a"\n    for t in ids:\n        c.execute("SELECT * FROM %s" % t)', "HIGH"),
    ('if ids:\n        n = "a"\n    c.execute("SELECT * FROM %s" % n)', "HIGH"),
    ('t = "a"\n    c.execute("SELECT * FROM %s" % ", ".join(t for t in ids))', "HIGH"),
    ('c.execute("SELECT * FROM t WHERE a IN (%s)" % ", ".join(ids))', "HIGH"),
    ('c.execute("SELECT * FROM t WHERE a = {a}".format(**ids))', "HIGH"),
    ('c.execute("SELECT * FROM t WHERE a = %s" % (n * 2))', "HIGH"),
    ('c.execute("SELECT * FROM t WHERE a = %s" % str(n))', "HIGH"),
    ('c.execute("SELECT * FROM t" + (" LIMIT 1" if n else ""))', None),
    ('c.execute("SELECT * FROM t" + (" LIMIT 1" if n else ids))', "HIGH"),
    # a list or a dictionary that something else can fill
    ('w = []\n    w.append("a = \'" + n + "\'")\n    c.execute("SELECT * FROM t WHERE " + " AND ".join(w))', "HIGH"),
    ('w = []\n    fill(w, n)\n    c.execute("SELECT * FROM t WHERE " + " AND ".join(w))', "HIGH"),
    ('w = []\n    z = w\n    z.append(n)\n    c.execute("SELECT * FROM t WHERE " + " AND ".join(w))', "HIGH"),
    ('w = ["a"] * 2\n    w[0] = n\n    c.execute("SELECT * FROM t WHERE " + " AND ".join(w))', "HIGH"),
    ('w = ["a" for _ in ids]\n    w.append(n)\n    c.execute("SELECT * FROM t WHERE " + " AND ".join(w))', "HIGH"),
    ('w = [] if n else ["a"]\n    w.append(n)\n    c.execute("SELECT * FROM t WHERE " + " AND ".join(w))', "HIGH"),
    ('d = {"a": "x"}\n    d["a"] = n\n    c.execute("SELECT * FROM %(a)s" % d)', "HIGH"),
    # a name that gets its value in another way
    ('t = "a"\n    match n:\n        case t:\n            c.execute("SELECT * FROM %s" % t)', "HIGH"),
    ('t = "a"\n    try:\n        g()\n    except ValueError as t:\n        c.execute("SELECT * FROM %s" % t)', "HIGH"),
    ('with g() as t:\n        c.execute("SELECT * FROM %s" % t)', "HIGH"),
    ('for T in ids:\n        c.execute("SELECT * FROM %s" % T)', "HIGH"),
    ('c.execute("SELECT * FROM %s" % TABLE)', None),
])
def test_what_a_query_is_made_of(body, severity):
    found = scan_file(SourceFile(path="a.py", lang="python", text=f"from flask import request\n\n\ndef f(c, n, ids, ops):\n    {body}\n"))
    assert [f.severity for f in found if f.rule == "INJ-SQL"] == ([severity] if severity else [])


@pytest.mark.parametrize("text, severity", [
    ('def f(password_field_name="password1"):\n    pass', None),
    ('password_field_name = "Zx81kQpLm92TtBvv"', "HIGH"),  # the name says one thing and the value another
    ('password = "password12x"', "HIGH"),
    ('def f():\n    """Like db://ana:Zx81kQpLm92@host/x"""', "LOW"),
    ('def f():\n    """Connects."""\n    return "db://ana:Zx81kQpLm92@host/x"', "HIGH"),
])
def test_a_name_or_an_example_is_not_a_leaked_password(text, severity):
    found = scan_file(SourceFile(path="a.py", lang="python", text=text))
    assert [f.severity for f in found if f.rule == "SEC-PASSWORD"] == ([severity] if severity else [])
    assert "Zx81" not in redact(text, "python") and not any("Zx81" in f.snippet for f in found)


def test_a_token_in_the_documentation_is_as_serious_as_anywhere():
    text = f'def f():\n    """Use ghp_{"a1B2" * 9}"""'
    assert [f.severity for f in scan_file(SourceFile(path="a.py", lang="python", text=text))] == ["CRITICAL"]


@pytest.mark.parametrize("code, severity", [
    ('import pickle\ndef f():\n    with open("model.pkl", "rb") as h:\n        return pickle.load(h)', "MEDIUM"),
    ('import pickle\ndef f(path):\n    return pickle.load(open(path, "rb"))', "MEDIUM"),
    ('import pickle, flask\ndef f():\n    return pickle.load(open("model.pkl", "rb"))', "MEDIUM"),
    ('def f(path):\n    with open(path) as h:\n        exec(compile(h.read(), path, "exec"))', "MEDIUM"),
    ('from types import CodeType\ndef f(code: CodeType):\n    exec(code)', "MEDIUM"),
    # it can come from outside, or it is not known
    ('import pickle, flask\ndef f(path):\n    return pickle.load(open(path, "rb"))', "HIGH"),
    ('import pickle\ndef f(request):\n    return pickle.load(open(request.args["p"], "rb"))', "HIGH"),
    ('import pickle\ndef f(data):\n    return pickle.loads(data)', "HIGH"),
    ('import pickle\nfrom urllib.request import urlopen\ndef f(u):\n    with urlopen(u) as h:\n        return pickle.load(h)', "HIGH"),
    ('import pickle\ndef f(s):\n    h = open("a")\n    h = s.makefile()\n    return pickle.load(h)', "HIGH"),
    ('import pickle\ndef f(s):\n    with open("a") as h:\n        for h in s:\n            return pickle.load(h)', "HIGH"),
    ('from types import CodeType\ndef f(code: str | CodeType):\n    exec(code)', "HIGH"),
    ('def f(text):\n    exec(compile(text, "a", "exec"))', "HIGH"),
    ('def f():\n    eval(input())', "HIGH"),
])
def test_where_the_code_and_the_pickles_come_from(code, severity):
    found = scan_file(SourceFile(path="a.py", lang="python", text=code))
    assert [f.severity for f in found if f.rule in {"INJ-EVAL", "INJ-DESER"}] == [severity]


@pytest.mark.parametrize("text, reported", [('PAGE % {"title": "Not found"}', False), ('PAGE % {"title": name}', True), ('"Hello " + name', True)])
def test_a_template_of_fixed_text(text, reported):
    code = f"import jinja2\nPAGE = '<h1>%(title)s</h1>'\ndef f(name):\n    return jinja2.Template({text})"
    assert ("INJ-TEMPLATE" in rules("a.py", code)) is reported
