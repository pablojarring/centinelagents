import pytest

from centinelagents.swarm.inventory import collect, is_test_path, language_of
from centinelagents.swarm.models import SourceFile
from centinelagents.swarm.rules import redact, scan_file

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
    ("Dockerfile", "FROM python:3.12\nUSER app"),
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
