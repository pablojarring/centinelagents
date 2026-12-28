"""Inspection of a live server or container: turns what the probes return into findings, topology and files."""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date

from . import access as acc
from .infra import SECRET_ENV
from .inventory import is_test_path, language_of
from .models import CodeFinding, CryptoUse, SourceFile
from .network import Host, Net, Port, Topology, Workload, kind_of, missing_auth
from .rules import _looks_secret
from .sysrules import located
from .tlsprobe import Tls, probe

# End of free security support. A version that is not here is not judged.
_EOL = {
    ("ubuntu", "16.04"): date(2021, 4, 30), ("ubuntu", "18.04"): date(2023, 5, 31), ("ubuntu", "20.04"): date(2025, 5, 31),
    ("ubuntu", "22.04"): date(2027, 4, 1), ("ubuntu", "24.04"): date(2029, 4, 1),
    ("debian", "9"): date(2022, 6, 30), ("debian", "10"): date(2024, 6, 30), ("debian", "11"): date(2026, 8, 31), ("debian", "12"): date(2028, 6, 30),
    ("centos", "7"): date(2024, 6, 30), ("centos", "8"): date(2021, 12, 31),
}
_BASE_SUID = re.compile(
    r"/(?:su|sudo|sudoedit|mount|umount|passwd|chsh|chfn|chage|gpasswd|newgrp|newuidmap|newgidmap|pkexec|fusermount3?|ping6?|at|crontab|ssh-keysign|"
    r"dbus-daemon-launch-helper|polkit-agent-helper-1|snap-confine|unix_chkpwd|pam_timestamp_check|grub2-set-bootflag|userhelper|usernetctl|"
    r"Xorg\.wrap|ntfs-3g|mount\.\w+|pppd|exim4|sendmail|cockpit-session|utempter|doas|bwrap|write|wall|expiry|staprun)$")
_LOGGERS = re.compile(r"auditd|rsyslog|syslog-ng|wazuh|osquery|falco|filebeat|fluent|vector|promtail|crowdstrike|falcon-sensor|amazon-cloudwatch")


@dataclass
class Snapshot:
    """All that remains of the system after the inspection, without secrets."""

    name: str
    files: list[SourceFile] = field(default_factory=list)
    findings: list[CodeFinding] = field(default_factory=list)
    topology: Topology = field(default_factory=Topology)
    facts: dict[str, str] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    log: list[dict] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)


def _place(system: str, what: str) -> Net:
    return Net(id="", name="", file=f"{system}/{what}", lang="host", live=True)


def parse_listening(text: str) -> list[Port]:
    """/proc/net/tcp: works on any Linux, without additional programs or permissions."""
    out = []
    for line in text.split("\n")[1:]:
        parts = line.split()
        if len(parts) < 4 or parts[3] != "0A":  # 0A = LISTEN
            continue
        address, port = parts[1].split(":")
        raw = bytes.fromhex(address)
        # The kernel writes each 32-bit word in the machine's order (little-endian on x86 and ARM).
        raw = b"".join(raw[i: i + 4][::-1] for i in range(0, len(raw), 4))
        ip = ipaddress.ip_address(raw)
        mapped = getattr(ip, "ipv4_mapped", None)
        out.append(Port(bind=str(mapped or ip), port=int(port, 16)))
    return out


def container_workload(system: str, info: dict) -> Workload:
    """From `docker inspect`. Of the environment variables only the names leave this function."""
    cfg, host = info.get("Config") or {}, info.get("HostConfig") or {}
    env = dict(e.split("=", 1) for e in cfg.get("Env") or [] if "=" in e)
    name = info.get("Name", "?").lstrip("/")
    settings = info.get("NetworkSettings") or {}
    ports = [Port(bind=b.get("HostIp") or "0.0.0.0", host_port=int(b["HostPort"]), port=int(inside.split("/")[0]))
             for inside, binds in (settings.get("Ports") or {}).items() for b in binds or [] if b.get("HostPort")]
    unique = {(p.port, p.host_port, p.public): p for p in ports}  # Docker repeats each port for IPv4 and IPv6
    mode = host.get("NetworkMode") or ""
    image, command = cfg.get("Image") or "", " ".join([*(cfg.get("Entrypoint") or []), *(cfg.get("Cmd") or [])])
    user = (cfg.get("User") or "").split(":")[0]
    options = host.get("SecurityOpt") or []
    return Workload(
        id=f"{system}#{info.get('Id', name)[:12]}", name=name, file=f"{system}/containers/{name}", lang="host", live=True, host=system, image=image,
        kind=kind_of(image, [int(p.split("/")[0]) for p in cfg.get("ExposedPorts") or {}]),
        networks=[] if mode == "host" else [v.get("NetworkID") or k for k, v in (settings.get("Networks") or {}).items() if k != "none"],
        ports=list(unique.values()), privileged=bool(host.get("Privileged")), host_network=mode == "host", host_pid=host.get("PidMode") == "host",
        capabilities=[c.upper().removeprefix("CAP_") for c in host.get("CapAdd") or []],
        mounts=[m["Source"].rstrip("/") or "/" for m in info.get("Mounts") or [] if m.get("Type") == "bind" and m.get("Source")],
        unconfined=any("unconfined" in o for o in options) and not host.get("Privileged"),
        root=user in {"", "root", "0"}, env_secrets=[k for k, v in env.items() if SECRET_ENV.search(k) and _looks_secret(v)],
        no_auth=missing_auth(image, env, command), memory_limit=bool(host.get("Memory")))


def _docker(a: acc.Access, snap: Snapshot, only: str = "") -> None:
    ids = [only] if only else [i for i in a.run("docker_ps").text.split("\n") if re.fullmatch(r"[0-9a-f]{64}", i)]
    if not ids:
        if not only and a.log[-1]["problem"] and "No such file" not in a.log[-1]["problem"]:
            snap.gaps.append(f"{snap.name}: containers were not reviewed ({a.log[-1]['problem']}).")
        return
    result = a.run("docker_inspect", names=ids)
    try:
        containers = json.loads(result.text or "[]")
    except ValueError:
        containers = []
    if only and not containers:
        raise acc.AccessError(f"{only}: {result.problem or 'the container does not exist'}")
    snap.topology.workloads = [container_workload(snap.name, c) for c in containers]
    used = {n for w in snap.topology.workloads for n in w.networks}
    nets = [n for n in a.run("docker_networks").text.split("\n") if re.fullmatch(r"[0-9a-z]{20,64}", n)]
    try:
        described = json.loads(a.run("docker_network", names=nets).text or "[]") if nets else []
    except ValueError:
        described = []
    for n in described:
        opts = n.get("Options") or {}
        if n.get("Id") in used:
            snap.topology.networks.append(Net(
                id=n["Id"], name=n.get("Name", "?"), file=f"{snap.name}/networks/{n.get('Name')}", lang="host", live=True, driver=n.get("Driver", "bridge"),
                internal=bool(n.get("Internal")), encrypted="encrypted" in opts and str(opts["encrypted"]).lower() != "false",
                isolated=str(opts.get("com.docker.network.bridge.enable_icc", "true")).lower() == "false"))
    snap.facts["containers"] = str(len(containers))


def _addresses(a: acc.Access) -> list[str]:
    try:
        data = json.loads(a.run("addresses").text)
        return [f"{i['local']}/{i['prefixlen']}" for link in data for i in link.get("addr_info", [])
                if not re.match(r"docker|br-|veth|cni|flannel|lo$", link.get("ifname", ""))]  # internal networks repeat on every machine
    except (ValueError, KeyError, TypeError):
        return a.run("addresses_basic").text.split()


def _host(a: acc.Access, snap: Snapshot) -> None:
    name, found = snap.name, snap.findings

    def add(rule: str, what: str, evidence: str, **kw) -> None:
        found.append(located(rule, _place(name, what), evidence, **kw))

    def unknown(what: str, probe: str) -> None:
        problem = next((e["problem"] for e in reversed(a.log) if e["why"] == acc.PROBES[probe].why), "")
        hint = "" if a.sudo else "; --sudo could give access"
        snap.gaps.append(f"{name}: {what} not checked ({problem or 'no answer'}{hint}).")

    os_info = dict(re.findall(r'(?m)^(\w+)="?([^"\n]*)"?$', a.run("os").text))
    system, version = os_info.get("ID", ""), os_info.get("VERSION_ID", "")
    snap.facts["system"] = os_info.get("PRETTY_NAME", "unknown")
    snap.facts["kernel"] = a.run("kernel").text.strip()
    if (end := _EOL.get((system, version))) and date.today() > end:
        add("HST-EOL", "os-release", snap.facts["system"], note=f"Free support ended on {end:%Y-%m-%d}.")

    listening = {(p.bind, p.port): p for probe in ("tcp", "tcp6") for p in parse_listening(a.run(probe).text)}
    for line in a.run("sockets").text.split("\n"):
        if m := re.search(r':(\d+)\s+\S+\s+users:\(\("([^"]+)"', line):
            for p in listening.values():
                if p.port == int(m.group(1)):
                    p.process = m.group(2)
    host = Host(name=name, addresses=_addresses(a), listening=sorted(listening.values(), key=lambda p: (p.port, p.bind)))
    snap.facts["open ports"] = ", ".join(sorted({f"{p.port}{f' ({p.process})' if p.process else ''}" for p in host.listening if p.public}, key=lambda s: int(s.split()[0]))) or "none"

    # Accounts
    passwd = [ln.split(":") for ln in a.run("passwd").text.split("\n") if ln.count(":") == 6]
    extra = [p[0] for p in passwd if p[2] == "0" and p[0] != "root"]
    if extra:
        add("HST-UID0", "etc/passwd", ", ".join(extra))
    groups = {g[0]: [u for u in g[3].split(",") if u] for ln in a.run("group").text.split("\n") if len(g := ln.split(":")) == 4}
    if equal := {g: groups[g] for g in ("docker", "lxd", "disk") if groups.get(g)}:
        add("HST-GROUP", "etc/group", "; ".join(f"{g}: {len(u)}" for g, u in equal.items()) + " accounts")
    sudoers = a.run("sudoers")
    if sudoers.ok:
        rules = re.findall(r"(?m)^\s*(?!#)(\S+)\s+\S+\s*=.*NOPASSWD:\s*ALL\b", sudoers.text)
        if rules:
            add("HST-SUDO", "etc/sudoers", f"NOPASSWD: ALL for {len(rules)} entries")
    else:
        unknown("sudo permissions", "sudoers")

    # Configuration files, SSH included
    for path, text in a.read_configs().items():
        lang = language_of(path) or ("conf" if path.startswith("/etc/") else None)
        if lang:
            snap.files.append(SourceFile(path=name + path, lang=lang, text=text, live=True))
    effective = a.run("sshd")
    if effective.ok:  # it already combines Include, Match and the default values: better than reading the files
        snap.files = [f for f in snap.files if "/etc/ssh/sshd_config" not in f.path]
        snap.files.append(SourceFile(path=f"{name}/etc/ssh/sshd-effective", lang="conf", text=effective.text, live=True))
    elif configs := [f for f in snap.files if f.path.endswith("/etc/ssh/sshd_config") or "sshd_config.d/" in f.path]:
        if not any(re.search(r"(?im)^\s*PasswordAuthentication\s", f.text) for f in configs):
            add("HST-SSH-PASS", "etc/ssh/sshd_config", "PasswordAuthentication is not set (default: yes)")

    # Updates
    if system in {"ubuntu", "debian"}:
        out = a.run("updates_apt")
        if out.ok:
            pending = {m.group(1) for m in re.finditer(r"(?m)^Inst (\S+) .*[Ss]ecurity", out.text)}
            if pending:
                add("HST-UPDATES", "packages", f"{len(pending)}: {', '.join(sorted(pending)[:8])}", note="According to the package lists on the machine, which could be old.")
        else:
            unknown("pending updates", "updates_apt")
    elif system in {"rhel", "centos", "fedora", "rocky", "almalinux", "amzn"}:
        out = a.run("updates_dnf")
        lines = [ln for ln in out.text.split("\n") if re.search(r"/Sec\.|security", ln)]
        if lines:
            add("HST-UPDATES", "packages", f"{len(lines)} advisories")
        elif not out.ok:
            unknown("pending updates", "updates_dnf")
    else:
        snap.gaps.append(f"{name}: pending updates are only checked on Debian, Ubuntu, Red Hat and derivatives.")
    if a.run("reboot").ok:
        add("HST-REBOOT", "reboot-required", "/var/run/reboot-required")

    # Firewall: a negative answer is only given if the rules could be read
    nft, ipt = a.run("nft"), a.run("iptables")
    if nft.ok or ipt.ok:
        host.firewall = bool(re.search(r"hook input[^}]*?(?:policy drop|\b(?:drop|reject)\b)", nft.text, re.S) or re.search(r"(?m)^:INPUT DROP|^-A INPUT .*-j (?:DROP|REJECT)|^-A INPUT .*-j ufw", ipt.text))
        if not host.firewall and any(p.public for p in host.listening):
            add("HST-FIREWALL", "firewall", "input without drop or reject rules")
    else:
        unknown("firewall", "nft")

    # Files and kernel
    for probe, rule, skip in (("suid", "HST-SUID", _BASE_SUID), ("world_writable", "HST-WRITABLE", None), ("readable_keys", "HST-KEYPERM", re.compile(r"/ssl-cert-snakeoil\.key$"))):
        lines = [ln for ln in a.run(probe).text.split("\n") if ln.startswith("/") and not (skip and skip.search(ln)) and not re.match(r"/(?:var/lib/(?:docker|containerd)|snap|proc|sys)/", ln)]
        if lines:
            add(rule, "permissions", ", ".join(lines[:6]) + (f" and {len(lines) - 6} more" if len(lines) > 6 else ""))
    for probe, bad, text in (("aslr", {"0"}, "kernel.randomize_va_space = 0"), ("syncookies", {"0"}, "net.ipv4.tcp_syncookies = 0"), ("redirects", {"1"}, "net.ipv4.conf.all.accept_redirects = 1")):
        if a.run(probe).text.strip() in bad:
            add("HST-KERNEL", "sysctl", text, severity="LOW" if probe != "aslr" else "HIGH")
    units = a.run("units")
    if units.ok and units.text.strip() and not _LOGGERS.search(units.text):
        add("HST-LOG", "services", "auditd, rsyslog or similar not running")
    snap.topology.hosts = [host]


def tls_findings(system: str, port: int, t: Tls) -> list[CodeFinding]:
    out, place = [], _place(system, f"tls/{port}")
    if t.speaks_tls and not t.post_quantum:
        f = located("PQC-TLS", place, f"port {port}: " + ("TLS 1.3 without ML-KEM groups" if t.tls13 else "without TLS 1.3"), note="Checked by asking the server.")
        f.crypto = CryptoUse(algorithm="ECDH", usage="confidentiality")
        out.append(f)
    if t.legacy:
        out.append(located("CRY-TLS-OLD", place, f"port {port}: accepts {t.legacy}"))
    return out


def _connect(address: str, snap: Snapshot) -> None:
    """Only to the machine the user named, and only to ports it said it has open."""
    ports = sorted({p.number for h in snap.topology.hosts for p in h.listening if p.public})[:40]
    reached = []
    for port in ports:
        t = probe(address, port, timeout=2.0)
        snap.log.append({"target": snap.name, "command": f"connect {address}:{port}", "why": "reachable port and TLS version", "ok": t.reachable, "problem": "", "seconds": 0, "bytes": 0})
        if t.reachable:
            reached.append(f"{port}{' (TLS, post-quantum)' if t.post_quantum else ' (TLS)' if t.speaks_tls else ''}")
            snap.findings += tls_findings(snap.name, port, t)
    snap.facts["reachable from here"] = ", ".join(reached) or "none"


def inspect(target: acc.Target, *, sudo: bool = False, connect: bool = False) -> Snapshot:
    """Inspects a target. If it cannot be reached it raises AccessError; a failed probe only leaves a gap."""
    snap = Snapshot(name=target.name)
    if target.kind == "endpoint":
        t = probe(target.destination, target.port)
        snap.log.append({"target": target.name, "command": f"connect {target.name}", "why": "TLS version and key exchange", "ok": t.reachable, "problem": "", "seconds": 0, "bytes": 0})
        if not t.reachable:
            raise acc.AccessError(f"{target.name}: does not accept connections from here")
        snap.facts["TLS"] = "no" if not t.speaks_tls else f"{'1.3' if t.tls13 else '1.2 or lower'}, key exchange {t.post_quantum or 'classical'}"
        snap.findings = tls_findings(target.name, target.port, t) if t.speaks_tls else [located("NET-CLEAR", _place(target.name, "tls"), f"port {target.port}: does not speak TLS")]
        return snap
    with acc.Access(target, sudo=sudo) as a:
        if target.kind == "host":
            if not (first := a.run("kernel")).ok:
                raise acc.AccessError(f"{target.name}: {first.problem}")
            _host(a, snap)
            _docker(a, snap)
        else:
            _docker(a, snap, only=target.name)
            for path, text in a.read_configs().items():
                snap.files.append(SourceFile(path=target.name + path, lang=language_of(path) or "conf", text=text, live=True))
        if target.path:
            before = len(snap.files)
            for path, text in a.read_tree().items():
                if (lang := language_of(path)) and not (lang == "javascript" and len(text) / (text.count("\n") + 1) > 400):
                    snap.files.append(SourceFile(path=target.name + path, lang=lang, text=text, in_test=is_test_path(path.removeprefix(target.path)), live=True))
            if len(snap.files) == before:
                snap.gaps.append(f"{target.name}: no code could be read from {target.path}.")
        snap.log, snap.refused = a.log, sorted(set(a.refused))
    if connect and target.kind == "host":
        _connect(target.destination.rpartition("@")[2] or "127.0.0.1", snap)
    if snap.refused:
        kinds = Counter(p.rsplit("/", 1)[-1] for p in snap.refused)
        snap.gaps.append(f"{target.name}: {len(snap.refused)} files with secrets were seen and not opened ({', '.join(list(kinds)[:4])}).")
    return snap
