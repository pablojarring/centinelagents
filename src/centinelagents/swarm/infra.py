"""Infrastructure as code: Docker Compose, Kubernetes, Terraform and the configuration files of common services."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any

import yaml

from .models import CodeFinding, SourceFile
from .network import Net, Port, Topology, Workload, kind_of, missing_auth
from .rules import _looks_secret, blank_comments, make
from .sysrules import located

SECRET_ENV = re.compile(r"(?i)(?:passw(?:or)?d|secret|token|api_?key|private_?key|credentials?)$")
_WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}


class Doc:
    """A YAML document with the line of each element."""

    def __init__(self, node: yaml.Node):
        self._lines: dict[int, int] = {}
        self._done: dict[int, Any] = {}  # an alias is built only once: nested aliases do not explode
        self._loader = yaml.SafeLoader("")
        self._keep: list[Any] = []
        self.data = self._build(node, 0)

    def _build(self, node: yaml.Node, depth: int) -> Any:
        if id(node) in self._done:
            return self._done[id(node)]
        if depth > 60:
            return None
        if isinstance(node, yaml.MappingNode):
            out: Any = {}
            self._done[id(node)] = out
            for k, v in node.value:
                value = self._build(v, depth + 1)
                if k.tag == "tag:yaml.org,2002:merge":
                    for part in value if isinstance(value, list) else [value]:
                        out.update({a: b for a, b in (part or {}).items() if a not in out} if isinstance(part, dict) else {})
                else:
                    out[str(k.value)] = value
                    self._lines[hash((id(out), str(k.value)))] = k.start_mark.line + 1
        elif isinstance(node, yaml.SequenceNode):
            out = []
            self._done[id(node)] = out
            out.extend(self._build(v, depth + 1) for v in node.value)
        else:
            try:
                out = self._loader.construct_object(node)
            except (yaml.YAMLError, ValueError):  # application tags, for example !Ref
                out = node.value
        if isinstance(out, (dict, list)):
            self._lines[id(out)] = node.start_mark.line + 1
        self._keep.append(out)  # keeps the identifiers valid
        return out

    def line(self, container: Any, key: str | None = None) -> int:
        if key is not None and (n := self._lines.get(hash((id(container), key)))):
            return n
        return self._lines.get(id(container), 1)


def load(text: str) -> list[Doc]:
    try:
        return [Doc(n) for n in yaml.compose_all(text, Loader=yaml.SafeLoader) if n is not None]
    except (yaml.YAMLError, RecursionError):
        return []


def _dict(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def _list(x: Any) -> list:
    return x if isinstance(x, list) else []


def _int(x: Any) -> int:
    try:
        return int(str(x).split("-")[0].split("/")[0])
    except ValueError:
        return 0


# --- Docker Compose ---


def is_compose(sf: SourceFile, docs: list[Doc]) -> bool:
    if len(docs) != 1 or not isinstance(docs[0].data, dict):
        return False
    services = _dict(docs[0].data.get("services"))
    return bool(services) and any(isinstance(s, dict) and ({"image", "build", "ports", "networks", "extends"} & s.keys()) for s in services.values())


def _compose_ports(spec: Any) -> list[Port]:
    out = []
    for p in _list(spec):
        if isinstance(p, dict):
            out.append(Port(bind=str(p.get("host_ip") or "0.0.0.0"), host_port=_int(p.get("published")) or None, port=_int(p.get("target"))))
            continue
        text = re.sub(r"\$\{[^}:]*(?::?-([^}]*))?\}", lambda m: m.group(1) or "0", str(p)).split("/")[0]
        m = re.fullmatch(r"(?:(\[[^\]]+\]|[^:]+):)?(?:([\d-]*):)?([\d-]+)", text)
        if m:
            ip, host, inside = m.groups()
            if ip and host is None and re.fullmatch(r"[\d-]+", ip):  # "8080:80"
                ip, host = None, ip
            published = _int(host) or (0 if host is None else _int(inside))
            # Without a host port Docker picks a random one, but it publishes it all the same.
            out.append(Port(bind=(ip or "0.0.0.0").strip("[]"), host_port=published or _int(inside), port=_int(inside)))
    return out


def compose_topology(sf: SourceFile, doc: Doc) -> Topology:
    data, t = doc.data, Topology()
    folder = sf.path
    declared = nets = _dict(data.get("networks"))
    services = {k: v for k, v in _dict(data.get("services")).items() if isinstance(v, dict)}
    if any(not s.get("networks") and not s.get("network_mode") for s in services.values()):
        nets = {"default": nets.get("default"), **nets}
    for name, spec in nets.items():
        spec = _dict(spec)
        opts = _dict(spec.get("driver_opts"))
        t.networks.append(Net(id=f"{folder}#{name}", name=name, file=sf.path, line=doc.line(declared, name) if name in declared else doc.line(data, "services"), in_test=sf.in_test,
                              driver=str(spec.get("driver") or "bridge"), internal=bool(spec.get("internal")),
                              encrypted="encrypted" in opts and str(opts["encrypted"]).lower() != "false",
                              isolated=str(opts.get("com.docker.network.bridge.enable_icc", "")).lower() == "false"))
    for name, s in services.items():
        env = s.get("environment")
        env = {str(k): "" if v is None else str(v) for k, v in env.items()} if isinstance(env, dict) else dict(
            str(e).split("=", 1) for e in _list(env) if "=" in str(e))
        mode = str(s.get("network_mode") or "")
        ports = _compose_ports(s.get("ports"))
        image = str(s.get("image") or "")
        mounts = [str(v.get("source") or "") if isinstance(v, dict) else str(v).split(":")[0] for v in _list(s.get("volumes"))]
        limits = _dict(_dict(_dict(s.get("deploy")).get("resources")).get("limits"))
        t.workloads.append(Workload(
            id=f"{folder}#service:{name}", name=name, file=sf.path, line=doc.line(data["services"], name), in_test=sf.in_test, image=image,
            kind=kind_of(image or name, [p.port for p in ports] + [_int(p) for p in _list(s.get("expose"))]),
            networks=[] if mode in {"host", "none"} else [f"{folder}#{n}" for n in (s.get("networks") or ["default"])],
            ports=ports, privileged=s.get("privileged") is True, host_network=mode == "host", host_pid=s.get("pid") == "host",
            capabilities=[str(c).upper().removeprefix("CAP_") for c in _list(s.get("cap_add"))],
            mounts=[m.rstrip("/") or "/" for m in mounts if m.startswith("/")],
            unconfined=any(re.search(r"(?:seccomp|apparmor)[:=]unconfined", str(o)) for o in _list(s.get("security_opt"))),
            root=True if str(s.get("user", "")).split(":")[0] in {"root", "0"} else None,
            env_secrets=[k for k, v in env.items() if SECRET_ENV.search(k) and _looks_secret(v)],
            no_auth=missing_auth(image, env, str(s.get("command") or "")), memory_limit=bool(s.get("mem_limit") or limits.get("memory"))))
    return t


# --- Kubernetes ---


def _pod_spec(doc: dict) -> dict:
    spec = _dict(doc.get("spec"))
    if doc["kind"] == "CronJob":
        spec = _dict(_dict(_dict(spec.get("jobTemplate")).get("spec")))
    return spec if doc["kind"] == "Pod" else _dict(_dict(spec.get("template")).get("spec"))


def _labels(doc: dict) -> dict:
    meta = _dict(doc.get("metadata")) if doc["kind"] == "Pod" else _dict(_dict(_dict(doc.get("spec")).get("template")).get("metadata"))
    return _dict(meta.get("labels"))


def k8s(files: list[tuple[SourceFile, Doc]]) -> tuple[Topology, list[CodeFinding]]:
    """All the manifests together: a Service in one file exposes the Deployment of another."""
    t, found = Topology(), []
    objects = [(sf, d, d.data) for sf, d in files]

    def ns(o: dict) -> str:
        return str(_dict(o.get("metadata")).get("namespace") or "default")

    def name(o: dict) -> str:
        return str(_dict(o.get("metadata")).get("name") or "?")

    policies = {ns(o) for _, _, o in objects if o["kind"] == "NetworkPolicy"}
    seen: dict[str, Net] = {}
    by_selector: list[tuple[str, dict, Workload]] = []
    for sf, d, o in objects:
        if o["kind"] not in _WORKLOADS:
            continue
        pod = _pod_spec(o)
        net = seen.setdefault(ns(o), Net(id=f"k8s:{ns(o)}", name=ns(o), file=sf.path, line=d.line(o, "metadata"), driver="kubernetes",
                                         policy=ns(o) in policies, in_test=sf.in_test))
        containers = [c for c in _list(pod.get("containers")) + _list(pod.get("initContainers")) if isinstance(c, dict)]
        pod_sec = _dict(pod.get("securityContext"))
        secs = [_dict(c.get("securityContext")) for c in containers]
        env = {str(e.get("name")): str(e.get("value")) for c in containers for e in _list(c.get("env")) if isinstance(e, dict) and e.get("value") is not None}
        image = " ".join(str(c.get("image") or "") for c in containers[:1])

        def non_root(s: dict) -> bool:
            user = s.get("runAsUser", pod_sec.get("runAsUser"))
            return s.get("runAsNonRoot", pod_sec.get("runAsNonRoot")) is True or (isinstance(user, int) and user != 0)

        w = Workload(
            id=f"k8s:{ns(o)}/{o['kind']}/{name(o)}", name=name(o), file=sf.path, line=d.line(o, "kind"), in_test=sf.in_test, image=image,
            kind=kind_of(image, [_int(_dict(p).get("containerPort")) for c in containers for p in _list(c.get("ports"))]), networks=[net.id],
            privileged=any(s.get("privileged") is True for s in secs), host_network=pod.get("hostNetwork") is True, host_pid=pod.get("hostPID") is True,
            capabilities=[str(c).upper().removeprefix("CAP_") for s in secs for c in _list(_dict(s.get("capabilities")).get("add"))],
            mounts=[str(_dict(_dict(v).get("hostPath")).get("path")).rstrip("/") or "/" for v in _list(pod.get("volumes")) if _dict(v).get("hostPath")],
            unconfined=any(_dict(s.get("seccompProfile")).get("type") == "Unconfined" for s in [pod_sec, *secs]),
            root=not all(non_root(s) for s in secs) if secs else None,
            env_secrets=[k for k, v in env.items() if SECRET_ENV.search(k) and _looks_secret(v)],
            no_auth=missing_auth(image, env, " ".join(str(c.get("command") or "") + str(c.get("args") or "") for c in containers)))
        t.workloads.append(w)
        by_selector.append((ns(o), _labels(o), w))
    t.networks = list(seen.values())
    services: dict[tuple[str, str], list[Workload]] = {}
    for _, _, o in objects:
        if o["kind"] != "Service":
            continue
        spec = _dict(o.get("spec"))
        selector = _dict(spec.get("selector"))
        targets = [w for n, labels, w in by_selector if selector and n == ns(o) and all(labels.get(k) == v for k, v in selector.items())]
        services[(ns(o), name(o))] = targets
        if spec.get("type") in {"LoadBalancer", "NodePort"}:
            for w in targets:
                w.ports += [Port(host_port=_int(_dict(p).get("nodePort") or _dict(p).get("port")) or None, port=_int(_dict(p).get("targetPort") or _dict(p).get("port")))
                            for p in _list(spec.get("ports"))]
    for sf, d, o in objects:
        spec = _dict(o.get("spec"))
        here = Net(id="", name="", file=sf.path, line=d.line(o, "kind"), in_test=sf.in_test)
        if o["kind"] == "Ingress":
            for rule in _list(spec.get("rules")):
                for path in _list(_dict(_dict(rule).get("http")).get("paths")):
                    service = str(_dict(_dict(_dict(path).get("backend")).get("service")).get("name"))
                    for w in services.get((ns(o), service), []):
                        w.ports.append(Port(host_port=443 if spec.get("tls") else 80, port=0))
            if not spec.get("tls"):
                found.append(located("NET-CLEAR", here, f"Ingress {name(o)}: without tls"))
        elif o["kind"] in {"Role", "ClusterRole"}:
            for r in _list(o.get("rules")):
                if "*" in _list(_dict(r).get("verbs")) and "*" in _list(_dict(r).get("resources")):
                    found.append(located("K8S-RBAC", here.model_copy(update={"line": d.line(r)}), f"{o['kind']} {name(o)}: verbs * on resources *"))
        elif o["kind"] in {"RoleBinding", "ClusterRoleBinding"} and _dict(o.get("roleRef")).get("name") == "cluster-admin":
            found.append(located("K8S-RBAC", here, f"{o['kind']} {name(o)}: cluster-admin"))
        elif o["kind"] == "Secret":
            values = {**_dict(o.get("data")), **_dict(o.get("stringData"))}
            real = [k for k, v in values.items() if v and not re.search(r"\{\{|\$\{|(?i:change.?me|example|placeholder|your)", str(v))]
            if real:
                found.append(located("K8S-SECRET", here, f"Secret {name(o)}: {', '.join(real[:6])}"))
    return t, found


# --- Terraform ---

_TF_BLOCK = re.compile(r'(?m)^\s*(resource|data)\s+"([\w-]+)"\s+"([\w-]+)"\s*\{')
_ANYWHERE = re.compile(r'"(?:0\.0\.0\.0/0|::/0|\*|Internet|any)"', re.I)
_WEB_PORTS = {80, 443}


def _block(text: str, start: int) -> str:
    """Body from the brace at `start` to the one that closes it, ignoring those inside strings."""
    depth = 0
    for m in re.finditer(r'"(?:\\.|[^"\\\n])*"|[{}]', text[start:]):
        depth += {"{": 1, "}": -1}.get(m.group(0), 0)
        if depth == 0:
            return text[start: start + m.end()]
    return text[start:]


def _open_ports(body: str) -> bool:
    """The range of an open rule includes something other than the web."""
    numbers = re.findall(r"(?:from_port|to_port|destination_port_range)\s*=\s*\"?(\d+|\*)", body)
    ranges = re.findall(r"\bports\s*=\s*\[([^\]]*)\]", body)
    numbers += [n for r in ranges for n in re.findall(r"\d+", r)]
    return not numbers or not all(n != "*" and int(n) in _WEB_PORTS for n in numbers)


def scan_terraform(sf: SourceFile) -> Iterator[CodeFinding]:
    text = blank_comments(sf.text, "conf")
    text = re.sub(r"//[^\n\"]*$", lambda m: " " * len(m.group(0)), text, flags=re.M)
    for m in _TF_BLOCK.finditer(text):
        kind, start = m.group(2), m.end() - 1
        body = _block(text, start)

        def at(rx: str) -> int | None:
            hit = re.search(rx, body)
            return text.count("\n", 0, start + hit.start()) + 1 if hit else None

        top = text.count("\n", 0, m.start(1)) + 1
        if kind in {"aws_security_group", "aws_default_security_group"}:
            for g in re.finditer(r"\bingress\s*(?:=\s*\[?\s*)?\{", body):
                rule = _block(body, g.end() - 1)
                if _ANYWHERE.search(rule) and _open_ports(rule):
                    yield make("NET-OPEN", sf, text.count("\n", 0, start + g.start()) + 1)
        elif kind in {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "google_compute_firewall", "azurerm_network_security_rule"}:
            outgoing = re.search(r'(?i)type\s*=\s*"egress"|direction\s*=\s*"(?:egress|outbound)"|access\s*=\s*"deny"|\bdeny\s*\{', body)
            if not outgoing and _ANYWHERE.search(body) and _open_ports(body):
                yield make("NET-OPEN", sf, top)
        if line := at(r'\bacl\s*=\s*"public-read(?:-write)?"|\bpublicly_accessible\s*=\s*true|\b(?:block_public_acls|block_public_policy|restrict_public_buckets|ignore_public_acls)\s*=\s*false'
                      r'|\ballow_(?:nested_items_to_be_public|blob_public_access)\s*=\s*true|"allUsers"'):
            yield make("TF-PUBLIC", sf, line)
        if line := at(r"\b(?:storage_encrypted|encrypted|at_rest_encryption_enabled|transit_encryption_enabled)\s*=\s*false"):
            yield make("TF-PLAIN", sf, line)
        if kind.startswith("aws_iam") and re.search(r'(?i)"?Action"?\s*[=:]\s*\[?\s*"\*"|\bactions\s*=\s*\[\s*"\*"', body) and re.search(r'(?i)"?Resources?"?\s*[=:]\s*\[?\s*"\*"', body):
            yield make("TF-IAM", sf, top)


# --- Service configuration ---


def _directive(text: str, name: str) -> tuple[str, int] | None:
    """First active value of a directive (in OpenSSH, the first one wins) and its line."""
    m = re.search(rf"(?im)^[ \t]*{name}[ \t=]+([^\n#]+)", text)
    return (m.group(1).strip().strip("\"'").lower(), text.count("\n", 0, m.start(1)) + 1) if m else None


def scan_service_config(sf: SourceFile) -> Iterator[CodeFinding]:
    name, text = PurePosixPath(sf.path).name, sf.text
    if name == "sshd_config" or "sshd_config.d/" in sf.path or sf.path.endswith("sshd-effective"):
        for key, bad, rule in (("PermitRootLogin", {"yes"}, "HST-SSH-ROOT"), ("PasswordAuthentication", {"yes"}, "HST-SSH-PASS"), ("PermitEmptyPasswords", {"yes"}, "HST-SSH-EMPTY")):
            hit = _directive(text.split("\nMatch ")[0], key)
            if hit and hit[0] in bad:
                yield make(rule, sf, hit[1])
    elif name == "redis.conf" or name.startswith("redis") and name.endswith(".conf"):
        bind = _directive(text, "bind")
        local = bind is not None and all(re.fullmatch(r"-?(?:127\.[\d.]+|::1)", b) for b in bind[0].split())
        if not _directive(text, "requirepass") and not _directive(text, "aclfile") and not local and (bind or _directive(text, "protected-mode") and _directive(text, "protected-mode")[0] == "no"):
            yield make("SRV-NOAUTH", sf, (bind or _directive(text, "protected-mode"))[1], note="Redis without requirepass.")
    elif name == "pg_hba.conf":
        for m in re.finditer(r"(?m)^[ \t]*host\w*[ \t]+\S+[ \t]+\S+[ \t]+(\S+)[ \t]+(?:\d[\d.]+[ \t]+)?trust\b", text):
            if not m.group(1).startswith(("127.", "::1", "localhost")):
                yield make("SRV-NOAUTH", sf, text.count("\n", 0, m.start(1)) + 1, note="PostgreSQL trusts any user from that address.")
    elif name == "mongod.conf":
        if (hit := _directive(text, "bindIp:?")) and re.search(r"0\.0\.0\.0|::(?!1)", hit[0]) and not re.search(r"(?m)^\s*authorization:\s*[\"']?enabled", text):
            yield make("SRV-NOAUTH", sf, hit[1], note="MongoDB listens on every interface without authorization.")
    elif name == "daemon.json":
        for m in re.finditer(r'"tcp://(?!127\.|localhost|\[::1\])[^"]*"', text):
            if not re.search(r'"tlsverify"\s*:\s*true', text):
                yield make("SRV-DOCKER-API", sf, text.count("\n", 0, m.start()) + 1)
    elif sf.lang == "conf" and (m := re.search(r"(?m)^\s*autoindex\s+on\s*;", text)):
        yield make("SRV-LISTING", sf, text.count("\n", 0, m.start()) + m.group(0).count("\n") + 1)


# --- Entry point ---


def analyze(files: list[SourceFile]) -> tuple[Topology, list[CodeFinding], list[str]]:
    """Topology described by the files, findings that do not depend on it, and what could not be read."""
    topology, found, gaps = Topology(), [], []
    manifests: list[tuple[SourceFile, Doc]] = []
    for sf in files:
        if sf.path.endswith(".tf"):
            found += scan_terraform(sf)
        elif sf.lang in {"conf", "json"}:
            found += scan_service_config(sf)
        elif sf.lang == "yaml" and re.search(r"(?m)^\s*(?:services\s*:|kind\s*:)", sf.text):
            docs = load(sf.text)
            if not docs and "{{" in sf.text:
                gaps.append(f"`{sf.path}` is a template (Helm or similar): render it and audit the result.")
            elif is_compose(sf, docs):
                topology = topology.merge(compose_topology(sf, docs[0]))
            else:
                for d in docs:
                    items = _list(d.data.get("items")) if isinstance(d.data, dict) and d.data.get("kind") == "List" else [d.data]
                    for item in items:
                        if isinstance(item, dict) and isinstance(item.get("kind"), str) and item.get("apiVersion"):
                            part = d if item is d.data else _view(d, item)
                            manifests.append((sf, part))
    if manifests:
        t, more = k8s(manifests)
        topology, found = topology.merge(t), found + more
    return topology, found, gaps


def _view(doc: Doc, item: dict) -> Doc:
    part = object.__new__(Doc)
    part.__dict__ = {**doc.__dict__, "data": item}
    return part
