import io
import json
import socket
import tarfile
import threading

import pytest
from typer.testing import CliRunner

from centinelagents.cli import app
from centinelagents.swarm import access, network, systems, tlsprobe
from centinelagents.swarm import graph as swarm
from centinelagents.swarm.access import AccessError, Result, parse_target

SECRET = "Zx81kQpLm92TtB"


def test_only_valid_targets():
    assert parse_target("ssh://ana@web1:2222/srv/app") == access.Target("host", "web1", "ana@web1", 2222, "/srv/app")
    assert parse_target("docker://db").kind == "container" and parse_target("tls://web1").port == 443 and not parse_target("tls://web1").remote
    for bad in ("ssh://-oProxyCommand=x", "ssh://a:b@h", "ssh://-x@h", "docker://a;b", "docker://--all", "ftp://x", "ssh://h/../etc", "ssh://h:99999", "", "web1"):
        with pytest.raises(AccessError):
            parse_target(bad)


def test_the_command_list_only_reads():
    readers = {"cat", "uname", "ip", "hostname", "ss", "sshd", "apt-get", "dnf", "stat", "nft", "iptables-save", "find", "systemctl", "readlink", "tar", "docker"}
    writes = {"-delete", "-exec", "-execdir", "-ok", "-fprint", "-fprintf", "-fls", "-x", "--extract", "-c", "exec", "run", "rm", "start", "stop", "restart", "install", "add", "flush", "-K", "-D", "-w"}
    for name, p in access.PROBES.items():
        assert p.argv[0] in readers, name
        assert not (writes - ({"-c"} if p.argv[0] == "stat" else set())) & set(p.argv[1:]), name
    assert "-s" in access.PROBES["updates_apt"].argv and access.PROBES["docker_copy"].argv[-1] == "-"
    assert not any(ch in " ".join(p.argv) for p in access.PROBES.values() for ch in ";|&`$>")


@pytest.mark.parametrize("path", ["/etc/shadow", "/etc/shadow-", "/root/.ssh/id_ed25519", "/etc/ssh/ssh_host_rsa_key", "/srv/app/.env", "/srv/app/.env.prod", "/etc/nginx/tls/site.key",
                                  "/etc/letsencrypt/archive/x/privkey1.pem", "/home/a/.aws/credentials", "/root/.docker/config.json", "/proc/1/environ"])
def test_secret_files(path):
    assert access.is_secret_path(path)
    assert not access.is_secret_path("/etc/ssh/ssh_host_rsa_key.pub") and not access.is_secret_path("/etc/ssh/sshd_config")


def tar_of(files, links=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            tar.addfile(info, io.BytesIO(text.encode()))
        for name, dest in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, dest
            tar.addfile(info)
    return out.getvalue()


NGINX = "server {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n"
CONTAINER = {
    "Id": "c" * 64, "Name": "/cache", "Config": {"Image": "redis:7", "User": "", "Env": [f"API_TOKEN={SECRET}", "LANG=C"], "ExposedPorts": {"6379/tcp": {}}, "Cmd": ["redis-server"]},
    "HostConfig": {"Privileged": False, "NetworkMode": "app", "CapAdd": ["CAP_SYS_ADMIN"], "SecurityOpt": ["seccomp=unconfined"]},
    "Mounts": [{"Type": "bind", "Source": "/srv/data"}],
    "NetworkSettings": {"Ports": {"6379/tcp": [{"HostIp": "0.0.0.0", "HostPort": "6379"}, {"HostIp": "::", "HostPort": "6379"}]}, "Networks": {"app": {"NetworkID": "e" * 64}}},
}
SERVER = {
    "uname -r": "6.8.0\n", "cat /etc/os-release": 'ID=ubuntu\nVERSION_ID="18.04"\nPRETTY_NAME="Ubuntu 18.04"\n',
    "cat /proc/net/tcp": "  sl  local_address rem_address st\n   0: 00000000:0016 00000000:0000 0A\n   1: 0100007F:1538 00000000:0000 0A\n   2: 00000000:0CEA 00000000:0000 0A\n   3: 0A00000A:9999 0B00000A:0016 01\n",
    "ip -j addr": json.dumps([{"ifname": "eth0", "addr_info": [{"local": "10.0.0.4", "prefixlen": 24}]}, {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1", "prefixlen": 16}]}]),
    "cat /etc/passwd": "root:x:0:0:r:/root:/bin/sh\ntoor:x:0:0::/:/bin/sh\nana:x:1000:1000::/home/ana:/bin/sh\n", "cat /etc/group": "root:x:0:\ndocker:x:999:ana\n",
    "apt-get": "Inst openssl [1] (2 Ubuntu:18.04/bionic-security [amd64])\nInst vim [1] (2 Ubuntu:18.04/bionic-updates [amd64])\n",
    "nft list ruleset": "table inet f { chain input { type filter hook input priority 0; policy accept; } }",
    "find -L": "/etc/ssh/sshd_config\n/etc/nginx/nginx.conf\n/etc/nginx/trap.conf\n/etc/nginx/site.key\n",
    "readlink": "/etc/ssh/sshd_config\n/etc/nginx/nginx.conf\n/etc/shadow\n", "-perm -4000": "/usr/bin/sudo\n/usr/local/bin/helper\n", "-perm -0002": "/etc/cron.d/job\n",
    "cat /proc/sys/kernel/randomize_va_space": "0\n", "docker ps": "c" * 64 + "\n", "docker inspect": json.dumps([CONTAINER]), "docker network ls": "e" * 64 + "\n",
    "docker network inspect": json.dumps([{"Id": "e" * 64, "Name": "app", "Driver": "bridge", "Options": {}}]),
}


@pytest.fixture
def server(monkeypatch):
    """A simulated server: answers by command and records everything it is asked."""
    asked = []

    def execute(self, argv, limit):
        line = argv[-1] if argv[0] == "ssh" else " ".join(argv)
        asked.append(argv)
        if "tar -cf - --ignore-failed-read -- " in line:
            return Result(tar_of({"etc/ssh/sshd_config": "PermitRootLogin yes\n", "etc/nginx/nginx.conf": NGINX}), True)
        if "tar " in line:
            return Result(tar_of({"./app.py": 'def f(c, n):\n    c.execute(f"SELECT * FROM t WHERE n = {n}")\n', "./.env": f"K={SECRET}", "./../../evil.py": "x = 1\n"}, [("./l.py", "/etc/shadow")]), True)
        out = next((v for k, v in SERVER.items() if k in line), None)
        return Result(out.encode(), True) if out is not None else Result(problem="not available")

    monkeypatch.setattr(access.Access, "_execute", execute)
    monkeypatch.setattr(access.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(access.subprocess, "run", lambda *a, **k: None)
    return asked


def test_inspects_a_whole_server(server):
    snap = systems.inspect(parse_target("ssh://ana@web1/srv/app"))
    found = {f.rule for f in snap.findings}
    assert {"HST-EOL", "HST-UID0", "HST-GROUP", "HST-UPDATES", "HST-FIREWALL", "HST-SUID", "HST-WRITABLE", "HST-KERNEL", "HST-SSH-PASS"} <= found
    assert "HST-SUDO" not in found and any("sudo permissions not checked" in g for g in snap.gaps)  # not having been able to look is not a finding
    [host] = snap.topology.hosts
    assert {(p.port, p.public) for p in host.listening} == {(22, True), (3306, True), (5432, False)}  # established connections do not count
    assert host.addresses == ["10.0.0.4/24"]
    exposed = [f for f in network.check(snap.topology) if f.rule == "NET-EXPOSED"]
    assert {f.file for f in exposed} == {"web1/containers/cache", "web1/ports"} and all(f.scope == "system" for f in exposed)
    [w] = snap.topology.workloads
    assert w.escape == "capability SYS_ADMIN" and w.unconfined and w.root and w.env_secrets == ["API_TOKEN"] and len(w.ports) == 1


def test_secrets_never_leave_the_server(server):
    snap = systems.inspect(parse_target("ssh://ana@web1/srv/app"))
    asked = "\n".join(" ".join(a) for a in server)
    assert "site.key" not in asked.split("readlink")[1] and "/etc/shadow" in snap.refused and "/etc/nginx/site.key" in snap.refused
    read = next(a[-1] for a in server if "tar -cf - --ignore-failed-read -- " in a[-1])
    assert "shadow" not in read and "trap" not in read
    assert SECRET not in repr(snap)
    assert "web1/srv/app/app.py" in {f.path for f in snap.files} and not any(f.path.endswith(("/l.py", ".env", "evil.py")) for f in snap.files)


def test_ssh_is_strict_and_quotes(server):
    systems.inspect(parse_target("ssh://ana@web1:2222/srv/my app;reboot"))
    first = server[0]
    assert first[0] == "ssh" and "StrictHostKeyChecking=yes" in first and "BatchMode=yes" in first and first[-3:-1] == ["--", "ana@web1"] and "-a" in first
    tree = next(a[-1] for a in server if "--exclude" in a[-1])
    assert "'/srv/my app;reboot'" in tree  # it travels as one argument, not as a command


def test_sudo_only_when_allowed_and_only_where_needed(server):
    systems.inspect(parse_target("ssh://ana@web1"))
    assert not any("sudo -n" in a[-1] for a in server)
    server.clear()
    systems.inspect(parse_target("ssh://ana@web1"), sudo=True)
    with_sudo = [a[-1] for a in server if "sudo -n" in a[-1]]
    assert with_sudo and all(any(" ".join(p.argv[:2]) in c.replace("'", "") for p in access.PROBES.values() if p.root) for c in with_sudo)
    assert not any("tar" in c for c in with_sudo)
    policy = access.sudoers_policy("ana")
    assert "ana ALL=(root) NOPASSWD: /usr/sbin/nft list ruleset" in policy and "NOPASSWD: ALL" not in policy and "tar" not in policy
    assert "\\(" not in policy and "-name \\*.key" in policy  # sudo rejects the whole file if a parenthesis is escaped, and `*` is a wildcard if it is not


def test_limits_and_failures(tmp_path):
    a = access.Access(access.Target("host", "local"))
    big = a._execute(["python3", "-c", "print('x' * 5000)"], 1000)
    assert not big.ok and "not read" in big.problem and big.out == b""
    assert "No such file" in a._execute(["/does/not/exist"], 10).problem
    with pytest.raises(AccessError):
        a.run("docker_inspect", names=["a\nb"])
    with pytest.raises(KeyError):
        a.run("rm -rf /")


def test_cli_inspect(server, tmp_path, monkeypatch):
    monkeypatch.delenv("CENTINEL_MODEL", raising=False)
    monkeypatch.setattr(swarm.shutil, "which", lambda name: "/usr/bin/ssh" if name == "ssh" else None)
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["inspect", "ssh://ana@web1/srv/app", "--out-dir", str(out), "--fail-on", "never"])
    assert result.exit_code == 0, result.output
    everything = "".join(p.read_text() for p in out.iterdir())
    assert SECRET not in everything
    report = (out / "report.md").read_text()
    assert "Paths from outside" in report and "```mermaid" in report and "INJ-SQL" in (out / "findings.json").read_text() and "machine web1" in report
    assert any(e["command"].startswith("cat /etc/passwd") for e in json.loads((out / "access-log.json").read_text()))
    assert CliRunner().invoke(app, ["inspect", "web1"]).exit_code == 2
    assert "NOPASSWD" in CliRunner().invoke(app, ["access"]).output


def test_unreachable_system_is_an_error(monkeypatch, tmp_path):
    monkeypatch.setattr(access.Access, "_execute", lambda self, argv, limit: Result(problem="Host key verification failed."))
    monkeypatch.setattr(access.shutil, "which", lambda name: "/usr/bin/ssh")
    monkeypatch.setattr(access.subprocess, "run", lambda *a, **k: None)
    result = CliRunner().invoke(app, ["inspect", "ssh://web1", "--out-dir", str(tmp_path)])
    assert result.exit_code == 2 and "Host key verification failed" in result.output


# --- TLS ---


def hello(version, extensions):
    ext = b"".join(k.to_bytes(2, "big") + len(v).to_bytes(2, "big") + v for k, v in extensions)
    body = version.to_bytes(2, "big") + b"r" * 32 + b"\x00" + b"\x13\x01" + b"\x00" + len(ext).to_bytes(2, "big") + ext
    shake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(shake).to_bytes(2, "big") + shake


def test_reads_what_the_server_chooses():
    assert tlsprobe.server_hello(hello(0x0303, [(43, b"\x03\x04"), (51, b"\x11\xec")])) == (0x0304, 0x11EC)
    assert tlsprobe.server_hello(hello(0x0302, [])) == (0x0302, 0)
    assert tlsprobe.server_hello(b"\x15\x03\x03\x00\x02\x02\x28") is None and tlsprobe.server_hello(b"\x16\x03") is None


def answer(server, replies):
    for reply in replies:
        conn, _ = server.accept()
        assert conn.recv(4096)[0] == 0x16
        conn.sendall(reply)
        conn.close()


def test_tls_against_a_server_that_answers(monkeypatch):
    replies = iter([b"\x15\x03\x03\x00\x02\x02\x28", hello(0x0303, [(43, b"\x03\x04"), (51, b"\x00\x1d")]), hello(0x0301, [])])
    server = socket.create_server(("127.0.0.1", 0))
    threading.Thread(target=answer, args=(server, replies), daemon=True).start()
    port = server.getsockname()[1]
    result = tlsprobe.probe("127.0.0.1", port)
    assert result == tlsprobe.Tls(True, True, True, "", "TLS 1.0")
    found = systems.tls_findings("web1", port, result)
    assert [f.rule for f in found] == ["PQC-TLS", "CRY-TLS-OLD"] and found[0].crypto.usage == "confidentiality"
    assert systems.tls_findings("web1", 1, tlsprobe.Tls(True, True, True, "X25519MLKEM768")) == []
    replies2 = iter([hello(0x0303, [(43, b"\x03\x04"), (51, b"\x11\xec")]), b"\x15\x03\x03\x00\x02\x02\x46"])
    second = socket.create_server(("127.0.0.1", 0))
    threading.Thread(target=answer, args=(second, replies2), daemon=True).start()
    assert tlsprobe.probe("127.0.0.1", second.getsockname()[1]) == tlsprobe.Tls(True, True, True, "X25519MLKEM768", "")
    second.close()
    server.close()
    assert not tlsprobe.probe("127.0.0.1", port, timeout=0.5).reachable
