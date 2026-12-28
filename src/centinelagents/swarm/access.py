"""Safe access to a server or a container.

The rules of this layer, enforced here and not in a prompt:
- Only the commands in PROBES exist. All of them read. There is no function that takes a command as text.
- Parameters are validated, and travel as separate arguments (quoted when they go through SSH).
- Files that hold secrets are never read; at most their existence and permissions are noted.
- Everything has a time and size limit, and is written down in a log that is delivered with the report.
- Language models never receive this object: they work on the sanitized snapshot it leaves in memory.
"""

from __future__ import annotations

import fnmatch
import io
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from .inventory import SKIP_DIRS

MAX_OUTPUT = 8_000_000
MAX_TREE = 200_000_000
MAX_FILE = 1_000_000

_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
_CONFIG_DIRS = ("/etc/ssh", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/haproxy", "/etc/docker", "/etc/postgresql", "/etc/mysql",
                "/etc/my.cnf.d", "/etc/redis", "/etc/systemd/system", "/etc/cron.d", "/etc/letsencrypt/live")
_CONFIG_FILES = ("/etc/redis.conf", "/etc/mongod.conf", "/etc/my.cnf", "/etc/crontab", "/etc/sysctl.conf")
# Never read, wherever they are. The match is on the full path and on the name.
SECRET_PATTERNS = (
    "/etc/shadow*", "/etc/gshadow*", "/etc/krb5.keytab", "/proc/*/environ", "/proc/kcore", "*/.ssh/*", "*/.aws/*", "*/.gnupg/*", "*/.kube/*",
    "*/.docker/config.json", "*/.netrc", "*/.pgpass", "*/.git-credentials", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx",
    "*/privkey*.pem", "*/id_rsa*", "*/id_ed25519*", "*/id_ecdsa*", "*/ssh_host_*_key", "*/.env", "*/.env.*", "*/credentials", "*/credentials.json",
    "*/service-account*.json", "*_history",
)


@dataclass(frozen=True)
class Probe:
    argv: tuple[str, ...]
    why: str
    root: bool = False  # gives more information with privileges; sudo is only used if the user allows it
    limit: int = MAX_OUTPUT


_KEYS = ("(", "-name", "*.key", "-o", "-name", "id_rsa", "-o", "-name", "id_dsa", "-o", "-name", "id_ecdsa", "-o", "-name", "id_ed25519", "-o",
         "-name", "ssh_host_*_key", ")", "!", "-name", "*.pub")
PROBES: dict[str, Probe] = {
    "os": Probe(("cat", "/etc/os-release"), "operating system version"),
    "kernel": Probe(("uname", "-r"), "kernel version"),
    "addresses": Probe(("ip", "-j", "addr"), "network interfaces"),
    "addresses_basic": Probe(("hostname", "-I"), "network addresses, if ip is missing"),
    "tcp": Probe(("cat", "/proc/net/tcp"), "listening ports"),
    "tcp6": Probe(("cat", "/proc/net/tcp6"), "listening ports (IPv6)"),
    "sockets": Probe(("ss", "-Hlntp"), "which program listens on each port", root=True),
    "passwd": Probe(("cat", "/etc/passwd"), "accounts with uid 0"),
    "group": Probe(("cat", "/etc/group"), "groups equivalent to root"),
    "sshd": Probe(("sshd", "-T"), "effective SSH configuration", root=True),
    "sudoers": Probe(("cat", "/etc/sudoers"), "sudo without password", root=True),
    "updates_apt": Probe(("apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"), "pending updates (simulation, installs nothing)"),
    "updates_dnf": Probe(("dnf", "-q", "--cacheonly", "updateinfo", "list", "security"), "pending security updates"),
    "reboot": Probe(("stat", "-c", "%n", "/var/run/reboot-required"), "pending reboot"),
    "nft": Probe(("nft", "list", "ruleset"), "firewall rules", root=True),
    "iptables": Probe(("iptables-save",), "firewall rules", root=True),
    "aslr": Probe(("cat", "/proc/sys/kernel/randomize_va_space"), "address space randomization"),
    "redirects": Probe(("cat", "/proc/sys/net/ipv4/conf/all/accept_redirects"), "ICMP redirects"),
    "syncookies": Probe(("cat", "/proc/sys/net/ipv4/tcp_syncookies"), "SYN flood protection"),
    "suid": Probe(("find", "/", "-xdev", "-type", "f", "-perm", "-4000", "-print"), "programs that run as their owner", root=True),
    "world_writable": Probe(("find", "/etc", "/usr/local", "/opt", "/srv", "-xdev", "-type", "f", "-perm", "-0002", "-print"),
                            "files anyone can modify", root=True),
    "readable_keys": Probe(("find", "/etc", "/root", "/home", "/opt", "/srv", "-xdev", "-maxdepth", "6", "-type", "f", *_KEYS, "-perm", "-0004", "-print"),
                           "private keys anyone can read (only the path)", root=True),
    "units": Probe(("systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"), "running services"),
    "configs": Probe(("find", "-L", *_CONFIG_DIRS, *_CONFIG_FILES, "-xdev", "-maxdepth", "4", "-type", "f", "-size", "-512k", "-print"),
                     "configuration files of known services"),
    "resolve": Probe(("readlink", "-f", "--", "{paths}"), "real path of each file before reading it"),
    "read": Probe(("tar", "-cf", "-", "--ignore-failed-read", "--", "{paths}"), "configuration files", limit=40_000_000),
    "tree": Probe(("tar", "-cf", "-", "--ignore-failed-read", "{excludes}", "-C", "{root}", "."), "code in the folder you named", limit=MAX_TREE),
    "docker_ps": Probe(("docker", "ps", "-q", "--no-trunc"), "running containers"),
    "docker_inspect": Probe(("docker", "inspect", "--type", "container", "--", "{names}"), "container configuration"),
    "docker_networks": Probe(("docker", "network", "ls", "-q", "--no-trunc"), "container networks"),
    "docker_network": Probe(("docker", "network", "inspect", "--", "{names}"), "network configuration"),
    "docker_copy": Probe(("docker", "cp", "{name}:{path}", "-"), "files of a container, without running anything inside", limit=MAX_TREE),
}


class AccessError(RuntimeError):
    pass


@dataclass(frozen=True)
class Target:
    """`local`, `ssh://user@host[:port][/folder]`, `docker://container[/folder]` or `tls://host:port`."""

    kind: str  # host | container | endpoint
    name: str
    destination: str = ""  # user@host; empty if it is this machine
    port: int = 22
    path: str = ""

    @property
    def remote(self) -> bool:
        return self.kind == "host" and bool(self.destination)


def parse_target(text: str) -> Target:
    if text in {"local", "host://local"}:
        return Target("host", "local")
    url = urlsplit(text)
    path = str(PurePosixPath(url.path)) if url.path not in {"", "/"} else ""
    if ".." in PurePosixPath(path).parts:
        raise AccessError(f"{text}: the folder cannot contain '..'")
    try:
        port = url.port or 22
    except ValueError as exc:
        raise AccessError(f"{text}: invalid port") from exc
    if url.password:
        raise AccessError("do not put passwords in the target: use an SSH key or an agent")
    if url.scheme == "local" or (url.scheme == "host" and url.netloc == "local"):
        return Target("host", "local", path=path)
    host = url.hostname or ""
    if url.scheme == "ssh" and re.fullmatch(_NAME, host) and (url.username is None or re.fullmatch(r"[A-Za-z_][\w.-]*", url.username)):
        return Target("host", host, f"{url.username}@{host}" if url.username else host, port, path)
    if url.scheme == "tls" and re.fullmatch(_NAME, host):
        return Target("endpoint", f"{host}:{url.port or 443}", host, url.port or 443)
    if url.scheme == "docker" and re.fullmatch(_NAME, url.netloc):
        return Target("container", url.netloc, path=path)
    raise AccessError(f"{text!r} is not a valid target. Use local, ssh://user@host[:port][/folder], docker://container[/folder] or tls://host:port")


def is_secret_path(path: str) -> bool:
    return any(fnmatch.fnmatchcase(path, p) for p in SECRET_PATTERNS) and not path.endswith(".pub")


def _in_config(path: str) -> bool:
    return path in _CONFIG_FILES or any(path.startswith(d + "/") for d in _CONFIG_DIRS)


@dataclass
class Result:
    out: bytes = b""
    ok: bool = False
    problem: str = ""

    @property
    def text(self) -> str:
        return self.out.decode("utf-8", "replace")


@dataclass
class Access:
    target: Target
    sudo: bool = False
    timeout: int = 60
    log: list[dict] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)  # secret files that were seen and not read
    _tmp: str = ""

    def __enter__(self) -> Access:
        if self.target.remote:
            if not shutil.which("ssh"):
                raise AccessError("the ssh client is not installed")
            self._tmp = tempfile.mkdtemp(prefix="centinel-")
        return self

    def __exit__(self, *_exc) -> None:
        if self._tmp:
            subprocess.run([*self._ssh(), "-O", "exit", self.target.destination], capture_output=True, timeout=10)
            shutil.rmtree(self._tmp, ignore_errors=True)

    def _ssh(self) -> list[str]:
        # Unknown host keys are refused: accepting them blindly is exactly the man in the middle this tool reports.
        return ["ssh", "-T", "-a", "-x", "-p", str(self.target.port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "ConnectTimeout=10", "-o", "ClearAllForwardings=yes", "-o", "ControlMaster=auto",
                "-o", f"ControlPath={self._tmp}/%C", "-o", "ControlPersist=60"]

    def run(self, probe: str, **params: str | list[str]) -> Result:
        """Runs a command from the list. `params` fill the gaps marked with braces."""
        p = PROBES[probe]
        argv: list[str] = []
        for arg in p.argv:
            if m := re.fullmatch(r"\{(\w+)\}", arg):
                value = params[m.group(1)]
                argv += [value] if isinstance(value, str) else value
            else:
                argv.append(arg.format(**params) if "{" in arg else arg)
        if any("\0" in a or "\n" in a for a in argv):
            raise AccessError("invalid parameter")
        if p.root and self.sudo:
            result = self._logged(["sudo", "-n", *argv], p)
            if result.ok or not result.problem.startswith("sudo"):
                return result
        return self._logged(argv, p)

    def _logged(self, argv: list[str], p: Probe) -> Result:
        full = [*self._ssh(), "--", self.target.destination, shlex.join(["timeout", str(self.timeout), *argv])] if self.target.remote else argv
        start = time.monotonic()
        result = self._execute(full, p.limit)
        shown = argv if len(argv) < 14 else [*argv[:12], f"… (+{len(argv) - 12})"]
        self.log.append({"target": self.target.name, "command": shlex.join(shown), "why": p.why, "ok": result.ok,
                         "problem": result.problem, "seconds": round(time.monotonic() - start, 2), "bytes": len(result.out)})
        return result

    def _execute(self, argv: list[str], limit: int) -> Result:
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as exc:
            return Result(problem=f"{argv[0]}: {exc.strerror}")
        errors: list[bytes] = []
        reader = threading.Thread(target=lambda: errors.append(proc.stderr.read(4000)) or proc.stderr.read(), daemon=True)
        reader.start()
        timer = threading.Timer(self.timeout + 15, proc.kill)
        timer.start()
        try:
            out = proc.stdout.read(limit + 1)
            if len(out) > limit:
                proc.kill()
                return Result(problem=f"more than {limit // 1_000_000} MB: not read")
            code = proc.wait()
        finally:
            timer.cancel()
            proc.stdout.close()
        reader.join(timeout=2)
        message = (errors[0] if errors else b"").decode("utf-8", "replace").strip().split("\n")[-1][:160]
        # find and tar exit with an error if a single file cannot be read, and what they did return is valid.
        return Result(out, code == 0, "" if code == 0 else message or f"exit code {code}")

    # --- files ---
    def _allowed(self, paths: list[str]) -> list[str]:
        good = []
        for p in paths:
            if is_secret_path(p):
                self.refused.append(p)
            else:
                good.append(p)
        return good

    def read_configs(self) -> dict[str, str]:
        """Configuration of known services. Links are resolved first: they could point to a secret."""
        if self.target.kind == "container":
            found: dict[str, str] = {}
            for d in (*_CONFIG_DIRS, *_CONFIG_FILES):
                found |= self._untar(self.run("docker_copy", name=self.target.name, path=d), str(PurePosixPath(d).parent))
            return found
        listed = self._allowed([p for p in self.run("configs").text.split("\n") if p.startswith("/")])[:400]
        if not listed:
            return {}
        real = [p for p in self.run("resolve", paths=listed).text.split("\n") if p.startswith("/")]
        paths = [p for p in self._allowed(sorted(set(real))) if _in_config(p) or p.startswith(("/etc/letsencrypt/archive/", "/usr/lib/systemd/"))]
        return self._untar(self.run("read", paths=paths), "/") if paths else {}

    def read_tree(self) -> dict[str, str]:
        """The code folder the user named in the target."""
        root = self.target.path
        if self.target.kind == "container":
            return self._untar(self.run("docker_copy", name=self.target.name, path=root), str(PurePosixPath(root).parent))
        excludes = [f"--exclude={d}" for d in sorted(SKIP_DIRS)] + [f"--exclude={PurePosixPath(p).name}" for p in SECRET_PATTERNS if "/etc/" not in p and p[-2:] != "/*"]
        return self._untar(self.run("tree", root=root, excludes=excludes), root)

    def _untar(self, result: Result, base: str) -> dict[str, str]:
        """Reads the archive in memory. Nothing is written to disk, and links are ignored."""
        found: dict[str, str] = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(result.out), mode="r|") as tar:
                for member in tar:
                    path = str(PurePosixPath(base) / member.name.removeprefix("./").lstrip("/"))
                    if ".." in PurePosixPath(member.name).parts:
                        continue  # a server that answers with paths outside what was asked
                    if not member.isfile() or member.size > MAX_FILE or any(part in SKIP_DIRS for part in PurePosixPath(path).parts[:-1]):
                        continue
                    if is_secret_path(path):
                        self.refused.append(path)
                        continue
                    data = tar.extractfile(member)
                    raw = data.read() if data else b""
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if text.strip() and "\0" not in text:
                        found[path] = text
        except tarfile.TarError:
            pass  # empty or cut: whatever was read is still good, and the log shows the problem
        return found


def sudoers_policy(user: str = "centinel") -> str:
    """Least privilege for `--sudo`: exactly the commands that need root, nothing else."""
    names = {"ss": "/usr/bin/ss", "sshd": "/usr/sbin/sshd", "cat": "/usr/bin/cat", "nft": "/usr/sbin/nft", "iptables-save": "/usr/sbin/iptables-save",
             "find": "/usr/bin/find"}
    lines = ["# /etc/sudoers.d/centinel — read-only commands used by `centinel inspect --sudo`. Check the paths with `command -v`.",
             "# A mistake in this folder disables sudo: validate the file with `visudo -cf FILE` before copying it there."]
    for name, p in PROBES.items():
        if p.root and p.argv[0] in names:
            args = " ".join(re.sub(r"([\\,:=!*?\[\]#])", r"\\\1", a) for a in p.argv[1:])
            lines.append(f"{user} ALL=(root) NOPASSWD: {names[p.argv[0]]}" + (f" {args}" if args else ' ""'))
    return "\n".join(lines) + "\n"
