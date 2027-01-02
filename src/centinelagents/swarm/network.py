"""Network model: who can reach whom, whatever the source (Compose, Kubernetes, Terraform or live systems)."""

from __future__ import annotations

import ipaddress
import re
from collections import deque

from pydantic import BaseModel, Field

from .models import CodeFinding
from .sysrules import located

OUTSIDE = "outside"
# (kind, image pattern, usual port)
_KINDS = [
    ("database", r"postgres|mysql|mariadb|mongo|mssql|oracle|cockroach|cassandra|clickhouse|influxdb|neo4j|couchdb|timescale|pgvector|supabase"),
    ("cache", r"redis|valkey|memcached|keydb|dragonfly"),
    ("queue", r"rabbitmq|kafka|nats|activemq|redpanda|pulsar"),
    ("search", r"elasticsearch|opensearch|solr|meilisearch|qdrant|weaviate|milvus|chroma"),
    ("secrets", r"hashicorp/vault|(?:^|/)vault(?::|$)|etcd|consul"),
    ("admin", r"adminer|phpmyadmin|pgadmin|portainer|mongo-express|redis-commander|kibana|jenkins|docker-registry|(?:^|/)registry(?::|$)"),
    ("proxy", r"nginx|traefik|haproxy|envoy|caddy"),
]
SENSITIVE = {"database", "cache", "queue", "search", "secrets", "admin"}
PORTS = {
    5432: ("database", "PostgreSQL"), 3306: ("database", "MySQL"), 27017: ("database", "MongoDB"), 1433: ("database", "SQL Server"),
    1521: ("database", "Oracle"), 9042: ("database", "Cassandra"), 5984: ("database", "CouchDB"), 6379: ("cache", "Redis"),
    11211: ("cache", "Memcached"), 5672: ("queue", "RabbitMQ"), 9092: ("queue", "Kafka"), 9200: ("search", "Elasticsearch"),
    6333: ("search", "Qdrant"), 2379: ("secrets", "etcd"), 8200: ("secrets", "Vault"), 8500: ("secrets", "Consul"),
    2375: ("admin", "Docker API without TLS"), 10250: ("admin", "kubelet"), 6443: ("admin", "Kubernetes API"), 3389: ("admin", "RDP"),
    5900: ("admin", "VNC"), 23: ("admin", "Telnet"), 21: ("admin", "FTP"), 111: ("admin", "rpcbind"), 2049: ("admin", "NFS"), 445: ("admin", "SMB"),
    15672: ("admin", "RabbitMQ management"),
}


class Port(BaseModel):
    bind: str = "0.0.0.0"
    host_port: int | None = None
    port: int = 0
    process: str = ""

    @property
    def public(self) -> bool:
        """Reachable from other machines, unless a firewall prevents it."""
        try:
            return not ipaddress.ip_address(self.bind.strip("[]") or "0.0.0.0").is_loopback
        except ValueError:
            return self.bind != "localhost"

    @property
    def number(self) -> int:
        return self.host_port or self.port


class Workload(BaseModel):
    """A container, a pod or a Compose service, with whatever is known about its isolation."""

    id: str
    name: str
    file: str
    line: int = 1
    lang: str = "yaml"
    live: bool = False
    in_test: bool = False
    host: str = ""  # system it runs on, if it is live
    image: str = ""
    kind: str = "app"
    networks: list[str] = Field(default_factory=list)
    ports: list[Port] = Field(default_factory=list)
    privileged: bool = False
    host_network: bool = False
    host_pid: bool = False
    capabilities: list[str] = Field(default_factory=list)
    mounts: list[str] = Field(default_factory=list)  # host paths
    unconfined: bool = False
    root: bool | None = None
    env_secrets: list[str] = Field(default_factory=list)  # only the names
    no_auth: str = ""
    memory_limit: bool | None = None

    @property
    def exposed(self) -> list[Port]:
        return [p for p in self.ports if p.public and (p.host_port or self.host_network)]

    @property
    def escape(self) -> str:
        """Why compromising this container is equivalent to compromising the machine, if it is."""
        if self.privileged:
            return "privileged"
        if any(m.endswith("docker.sock") or m.endswith("containerd.sock") or m in {"/var/run", "/run"} for m in self.mounts):
            return "container engine socket"
        if any(m in {"/", "/etc", "/root", "/proc", "/sys", "/var/lib/docker"} for m in self.mounts):
            return "mounts system folders of the host"
        if bad := sorted({"SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "ALL"} & set(self.capabilities)):
            return "capability " + ", ".join(bad)
        return ""


class Net(BaseModel):
    id: str
    name: str
    file: str
    line: int = 1
    lang: str = "yaml"
    live: bool = False
    in_test: bool = False
    driver: str = "bridge"
    internal: bool = False
    encrypted: bool = False
    policy: bool = True  # in Kubernetes: a NetworkPolicy limits the traffic. In the rest, isolation is the network itself
    isolated: bool = False  # inter-container communication disabled


class Host(BaseModel):
    name: str
    addresses: list[str] = Field(default_factory=list)  # with prefix: 10.0.0.4/24
    listening: list[Port] = Field(default_factory=list)
    firewall: bool | None = None  # None: could not be checked


class Topology(BaseModel):
    workloads: list[Workload] = Field(default_factory=list)
    networks: list[Net] = Field(default_factory=list)
    hosts: list[Host] = Field(default_factory=list)

    def merge(self, other: Topology) -> Topology:
        nets = {n.id: n for n in [*self.networks, *other.networks]}  # an overlay network seen from two machines is one network
        return Topology(workloads=[*self.workloads, *other.workloads], networks=list(nets.values()), hosts=[*self.hosts, *other.hosts])

    @property
    def empty(self) -> bool:
        return not (self.workloads or self.hosts)


def kind_of(image: str, ports: list[int]) -> str:
    base = image.lower().split("@")[0]
    for kind, rx in _KINDS:
        if re.search(rx, base):
            return kind
    return next((PORTS[p][0] for p in ports if p in PORTS), "app")


def missing_auth(image: str, env: dict[str, str], command: str) -> str:
    """Data services configured to accept anyone."""
    img = image.lower().split("@")[0]
    if re.search(r"redis|valkey|keydb", img) and "requirepass" not in command and "aclfile" not in command and not {"REDIS_PASSWORD", "REDIS_PASSWORD_FILE"} & env.keys():
        return "Redis without a password" if ".conf" not in command else ""
    if re.search(r"(?:^|/)mongo(?::|$)", img) and not any(k.startswith("MONGO_INITDB_ROOT_USERNAME") for k in env) and "--auth" not in command:
        return "MongoDB without authentication"
    if "elasticsearch" in img and env.get("xpack.security.enabled", "").lower() == "false":
        return "Elasticsearch with security disabled"
    if "opensearch" in img and env.get("DISABLE_SECURITY_PLUGIN", env.get("plugins.security.disabled", "")).lower() == "true":
        return "OpenSearch with security disabled"
    if env.get("POSTGRES_HOST_AUTH_METHOD", "").lower() == "trust":
        return "PostgreSQL in trust mode"
    if any(env.get(k, "").lower() in {"yes", "1", "true"} for k in ("MYSQL_ALLOW_EMPTY_PASSWORD", "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD", "ALLOW_EMPTY_PASSWORD")):
        return "empty password allowed"
    return ""


def subnets_shared(a: Host, b: Host) -> bool:
    def nets(h: Host) -> set:
        out = set()
        for text in h.addresses:
            try:
                iface = ipaddress.ip_interface(text)
            except ValueError:
                continue
            if not iface.ip.is_loopback and not iface.ip.is_link_local and iface.network.prefixlen < iface.max_prefixlen:
                out.add(iface.network)
        return out
    return bool(nets(a) & nets(b))


def edges(t: Topology) -> dict[str, list[tuple[str, str]]]:
    """Reachability graph: node -> [(node, how)]."""
    out: dict[str, list[tuple[str, str]]] = {OUTSIDE: []}
    members: dict[str, list[Workload]] = {}
    for w in t.workloads:
        for n in w.networks:
            members.setdefault(n, []).append(w)
    open_nets = {n.id: n for n in t.networks if not n.isolated and not (n.driver == "kubernetes" and n.policy)}
    for w in t.workloads:
        if w.exposed:
            out[OUTSIDE].append((w.id, "port " + ", ".join(sorted({str(p.number) for p in w.exposed}, key=int)[:4])))
        for n in w.networks:
            if n in open_nets:
                out.setdefault(w.id, []).extend((o.id, f"network {open_nets[n].name}") for o in members[n] if o.id != w.id)
        if w.escape and w.host:
            out.setdefault(w.id, []).append((f"host:{w.host}", w.escape))
    for h in t.hosts:
        me = f"host:{h.name}"
        published = {p.number for w in t.workloads if w.host == h.name for p in w.ports}
        ports = [p for p in h.listening if p.public and p.number not in published]
        if ports:
            out[OUTSIDE].append((me, "port " + ", ".join(str(p.number) for p in ports[:4])))
        out.setdefault(me, []).extend((w.id, "controls its containers") for w in t.workloads if w.host == h.name)
        for o in t.hosts:
            if o.name != h.name and any(p.public for p in o.listening) and subnets_shared(h, o):
                out[me].append((f"host:{o.name}", "same private network"))
    return out


def attack_paths(t: Topology, limit: int = 12) -> list[list[tuple[str, str]]]:
    """Shortest route from outside to each sensitive service and each machine that goes through a container."""
    graph = edges(t)
    parent: dict[str, tuple[str, str]] = {OUTSIDE: ("", "")}
    queue = deque([OUTSIDE])
    while queue:
        node = queue.popleft()
        for nxt, how in graph.get(node, []):
            # Listening on a port does not hand over the machine: from outside, only containers count as a first step.
            if nxt not in parent and not (node == OUTSIDE and nxt.startswith("host:")):
                parent[nxt] = (node, how)
                queue.append(nxt)
    by_id = {w.id: w for w in t.workloads}
    goals = [w.id for w in t.workloads if w.kind in SENSITIVE] + [f"host:{h.name}" for h in t.hosts] + [w.id for w in t.workloads if w.escape and not w.host]
    paths = []
    for goal in dict.fromkeys(goals):
        if goal not in parent:
            continue
        path, node = [], goal
        while node:
            path.append((by_id[node].name if node in by_id else node.replace("host:", "machine "), parent[node][1]))
            node = parent[node][0]
        path.reverse()
        if goal in by_id and by_id[goal].escape and not by_id[goal].host:
            path.append(("the machine that runs it", by_id[goal].escape))
        paths.append(path)
    return sorted(paths, key=len)[:limit]


def show_path(path: list[tuple[str, str]]) -> str:
    return path[0][0] + "".join(f" →[{how}] {name}" for name, how in path[1:])


def check(t: Topology) -> list[CodeFinding]:
    """The same checks for a Compose file, a Kubernetes manifest and a running container."""
    out: list[CodeFinding] = []
    for w in t.workloads:
        if w.privileged:
            out.append(located("CTR-PRIVILEGED", w, f"{w.name}: privileged"))
        elif w.escape == "container engine socket":
            out.append(located("CTR-SOCKET", w, f"{w.name}: mounts the engine socket"))
        elif w.escape:
            out.append(located("CTR-ESCAPE", w, f"{w.name}: {w.escape}"))
        if w.host_network:
            out.append(located("CTR-HOSTNET", w, f"{w.name}: uses the host network"))
        if w.host_pid:
            out.append(located("CTR-HOSTPID", w, f"{w.name}: sees the host processes"))
        if w.unconfined:
            out.append(located("CTR-UNCONFINED", w, f"{w.name}: seccomp or AppArmor disabled"))
        if w.env_secrets:
            out.append(located("CTR-ENV", w, f"{w.name}: {', '.join(w.env_secrets[:6])}"))
        if w.root:
            out.append(located("CTR-ROOT", w, f"{w.name}: runs as root"))
        if w.kind in SENSITIVE and w.exposed:
            ports = ", ".join(f"{p.bind}:{p.number}" for p in w.exposed)
            out.append(located("NET-EXPOSED", w, f"{w.name} ({w.kind}): {ports}", severity="CRITICAL" if w.no_auth else None,
                               note=f"{w.no_auth}." if w.no_auth else ""))
        if w.no_auth:
            out.append(located("NET-NOAUTH", w, f"{w.name}: {w.no_auth}"))
    for n in t.networks:
        members = [w for w in t.workloads if n.id in w.networks]
        if n.driver == "overlay" and not n.encrypted:
            out.append(located("NET-OVERLAY", n, f"network {n.name}: overlay without encryption"))
        if n.driver == "kubernetes" and not n.policy and members:
            out.append(located("NET-POLICY", n, f"namespace {n.name}: {len(members)} workloads without NetworkPolicy"))
        elif n.driver != "kubernetes" and not n.isolated:
            front, back = [w for w in members if w.exposed and w.kind not in SENSITIVE], [w for w in members if w.kind in SENSITIVE]
            # Only if somebody is there who does not need to be: the exposed service that uses the database is legitimate.
            if front and back and len(members) >= 4:
                out.append(located("NET-FLAT", n, f"network {n.name}: {', '.join(w.name for w in members[:8])}",
                                   note=f"{front[0].name} is exposed and shares the network with {back[0].name}."))
    for w in t.workloads:
        if w.exposed and w.escape:
            out.append(located("NET-TAKEOVER", w, f"outside → {w.name} → machine ({w.escape})"))
    for h in t.hosts:
        published = {p.number for w in t.workloads if w.host == h.name for p in w.ports}
        for p in h.listening:
            if p.public and p.number in PORTS and p.number not in published:
                kind, label = PORTS[p.number]
                out.append(located("NET-EXPOSED", Net(id="", name="", file=f"{h.name}/ports", lang="host", live=True), f"{label} on {p.bind}:{p.number}",
                                   severity="CRITICAL" if p.number == 2375 else None,
                                   note="Whoever reaches this port controls the machine as root." if p.number == 2375 else ""))
    return out


def mermaid(t: Topology, limit: int = 40) -> str:
    """Diagram that GitHub draws by itself."""
    graph = edges(t)
    names = {w.id: f"{w.name}{'' if w.kind == 'app' else f' · {w.kind}'}" for w in t.workloads} | {f"host:{h.name}": f"machine {h.name}" for h in t.hosts}
    ids = {OUTSIDE: "outside"} | {k: f"n{i}" for i, k in enumerate(names)}

    def clean(s: str) -> str:
        return re.sub(r"[^\w .,:/·-]", " ", s)[:60]

    lines, used, drawn = ["flowchart LR"], set(), set()
    nets = {n.id: n for n in t.networks}
    for i, n in enumerate(nets.values()):
        members = [w for w in t.workloads if n.id in w.networks]
        if members and len(drawn) < limit:
            lines.append(f'  subgraph net{i}["{clean(n.name)} ({clean(n.driver)})"]')
            for w in members:
                if w.id not in drawn:
                    lines.append(f'    {ids[w.id]}["{clean(names[w.id])}"]')
                    drawn.add(w.id)
            lines.append("  end")
    for a, targets in graph.items():
        for b, how in targets:
            if how.startswith("network ") or how == "controls its containers" or (a, b) in used or len(used) >= limit:
                continue
            used.add((a, b))
            left = 'outside(("outside"))' if a == OUTSIDE else f'{ids[a]}["{clean(names[a])}"]'
            lines.append(f'  {left} -->|"{clean(how)}"| {ids[b]}["{clean(names[b])}"]')
    return "\n".join(lines) if drawn or used else ""
