import pytest

from centinelagents.swarm import infra, network, patches
from centinelagents.swarm.inventory import language_of
from centinelagents.swarm.models import SourceFile
from centinelagents.swarm.network import Host, Net, Port, Topology, Workload


def source(path, text):
    return SourceFile(path=path, lang=language_of(path), text=text)


def analyze(*files):
    topology, found, gaps = infra.analyze([source(p, t) for p, t in files])
    return topology, found + network.check(topology), gaps


def rules(*files):
    return {f.rule for f in analyze(*files)[1]}


BAD = """services:
  web:
    image: nginx:1.27
    ports: ["80:80"]
  api:
    build: .
    environment:
      DB_PASSWORD: hunter2Xq91z
  worker:
    image: acme/worker:3
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
  db:
    image: postgres:16
    environment: {POSTGRES_HOST_AUTH_METHOD: trust}
    ports:
      - "5432:5432"
"""
GOOD = """services:
  web:
    image: nginx:1.27
    ports: ["443:443"]
    networks: [front]
  api:
    image: acme/api:1
    networks: [front, data]
    environment:
      DB_PASSWORD_FILE: /run/secrets/db
  db:
    image: postgres:16
    networks: [data]
    ports: ["127.0.0.1:5432:5432"]
networks:
  front:
  data:
    internal: true
"""


def test_compose_bad_and_good():
    topology, found, _ = analyze(("docker-compose.yml", BAD))
    by_rule = {f.rule: f for f in found}
    assert {"CTR-ENV", "CTR-SOCKET", "NET-EXPOSED", "NET-NOAUTH", "NET-FLAT"} == set(by_rule)
    assert by_rule["NET-EXPOSED"].severity == "CRITICAL" and by_rule["NET-EXPOSED"].line == 13  # exposed and without authentication
    assert "hunter2" not in "".join(f.model_dump_json() for f in found)
    paths = [network.show_path(p) for p in network.attack_paths(topology)]
    assert "outside →[port 80] web →[network default] worker →[container engine socket] the machine that runs it" in paths
    assert rules(("docker-compose.yml", GOOD)) == set()
    good = [network.show_path(p) for p in network.attack_paths(analyze(("docker-compose.yml", GOOD))[0])]
    assert good == ["outside →[port 443] web →[network front] api →[network data] db"]  # it is told, but it is not a failure


@pytest.mark.parametrize("spec, expected", [
    ('"8080:80"', [("0.0.0.0", 8080)]), ('"127.0.0.1:8080:80"', [("127.0.0.1", 8080)]), ('"80"', [("0.0.0.0", 80)]), ("5432:5432", [("0.0.0.0", 5432)]),
    ('"${PORT:-9000}:80"', [("0.0.0.0", 9000)]), ('"[::1]:81:80"', [("::1", 81)]), ("{target: 80, published: 8081, host_ip: 127.0.0.1}", [("127.0.0.1", 8081)]),
])
def test_compose_ports(spec, expected):
    t, _, _ = analyze(("compose.yaml", f"services:\n  a:\n    image: x\n    ports:\n      - {spec}\n"))
    assert [(p.bind, p.host_port) for p in t.workloads[0].ports] == expected
    assert bool(t.workloads[0].exposed) == (not expected[0][0].startswith(("127.", "::1")))


DEPLOYMENT = """apiVersion: apps/v1
kind: Deployment
metadata: {name: %s, namespace: shop}
spec:
  template:
    metadata: {labels: {app: %s}}
    spec:
      containers:
        - name: c
          image: %s
          securityContext: %s
"""


def test_kubernetes_joins_files():
    web = ("k/web.yaml", DEPLOYMENT % ("web", "web", "shop/web:1", "{privileged: true}"))
    db = ("k/db.yaml", DEPLOYMENT % ("db", "db", "postgres:16", "{runAsNonRoot: true}"))
    service = ("k/svc.yaml", "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {type: LoadBalancer, selector: {app: web}, ports: [{port: 80}]}\n")
    policy = ("k/policy.yaml", "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: deny, namespace: shop}\nspec: {podSelector: {}}\n")
    topology, found, _ = analyze(web, db, service)
    assert {"CTR-PRIVILEGED", "CTR-ROOT", "NET-POLICY", "NET-TAKEOVER"} == {f.rule for f in found}
    assert any("db" in network.show_path(p) for p in network.attack_paths(topology))
    topology, found, _ = analyze(web, db, service, policy)
    assert "NET-POLICY" not in {f.rule for f in found} and not any("db" in network.show_path(p) for p in network.attack_paths(topology))
    assert rules(("k/r.yaml", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: g}\nrules:\n  - {verbs: ['*'], resources: ['*'], apiGroups: ['*']}\n")) == {"K8S-RBAC"}
    assert rules(("k/s.yaml", "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\ndata: {password: aHVudGVy}\n")) == {"K8S-SECRET"}
    assert rules(("k/i.yaml", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: i}\nspec: {rules: []}\n")) == {"NET-CLEAR"}


@pytest.mark.parametrize("body, expected", [
    ('resource "aws_security_group" "a" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', {"NET-OPEN"}),
    ('resource "aws_security_group" "a" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n  egress {\n    from_port = 0\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}', set()),
    ('resource "google_compute_firewall" "a" {\n  allow {\n    ports = ["5432"]\n  }\n  source_ranges = ["0.0.0.0/0"]\n}', {"NET-OPEN"}),
    ('resource "aws_db_instance" "a" {\n  publicly_accessible = true\n  storage_encrypted = false\n}', {"TF-PUBLIC", "TF-PLAIN"}),
    ('resource "aws_iam_policy" "a" {\n  policy = jsonencode({ Statement = [{ Action = "*", Resource = "*" }] })\n}', {"TF-IAM"}),
    ('resource "aws_iam_policy" "a" {\n  policy = jsonencode({ Statement = [{ Action = "s3:Get*", Resource = "*" }] })\n}', set()),
    ('# resource "aws_db_instance" "a" { publicly_accessible = true }', set()),
])
def test_terraform(body, expected):
    assert rules(("main.tf", body)) == expected


@pytest.mark.parametrize("path, text, expected", [
    ("sshd_config", "PermitRootLogin yes\nPasswordAuthentication no\nPasswordAuthentication yes\n", {"HST-SSH-ROOT"}),  # the first value wins
    ("sshd_config", "PermitRootLogin no\n#PasswordAuthentication yes\nMatch User x\n  PasswordAuthentication yes\n", set()),
    ("redis.conf", "bind 0.0.0.0\n", {"SRV-NOAUTH"}), ("redis.conf", "bind 127.0.0.1 -::1\n", set()), ("redis.conf", "bind 0.0.0.0\nrequirepass x\n", set()),
    ("pg_hba.conf", "host all all 0.0.0.0/0 trust\n", {"SRV-NOAUTH"}), ("pg_hba.conf", "host all all 127.0.0.1/32 trust\nhost all all 10.0.0.0/8 scram-sha-256\n", set()),
    ("daemon.json", '{"hosts": ["tcp://0.0.0.0:2375"]}', {"SRV-DOCKER-API"}), ("daemon.json", '{"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": true}', set()),
    ("nginx.conf", "server {\n  autoindex on;\n}", {"SRV-LISTING"}),
])
def test_service_configuration(path, text, expected):
    assert rules((path, text)) == expected


def test_yaml_does_not_hang_or_break():
    bomb = "services:\n  a: &a {image: x}\n" + "".join(f"  b{i}: &b{i} {{image: x, l: [{', '.join([f'*{p}'] * 9)}]}}\n" for i, p in enumerate(["a"] + [f"b{i}" for i in range(20)]))
    assert len(analyze(("docker-compose.yml", bomb))[0].workloads) == 22
    assert "template" in analyze(("chart/t.yaml", "kind: {{ .Values.kind }}\nspec: {{- toYaml . }}\n"))[2][0]
    assert analyze(("docker-compose.yml", "services: [1, 2]\nnetworks: 3\n"))[1] == []
    assert analyze(("k.yaml", "kind: Deployment\napiVersion: v1\nspec: null\nmetadata: []\n"))[0].workloads


def test_exposed_port_has_a_validated_fix():
    sf = source("docker-compose.yml", BAD.replace("    environment: {POSTGRES_HOST_AUTH_METHOD: trust}\n", ""))
    found = [f for f in network.check(infra.analyze([sf])[0]) if f.rule == "NET-EXPOSED"]
    found[0].id = "1"
    accepted, contents, rejected = patches.validate(patches.rule_edits(found, {sf.path: sf}), found, {sf.path: sf})
    assert len(accepted) == 1 and '- "127.0.0.1:5432:5432"' in contents[sf.path] and '["80:80"]' in contents[sf.path] and not rejected


def test_compromise_spreads_between_machines():
    front = Workload(id="a#web", name="web", file="a", live=True, host="a", networks=["n1"], ports=[Port(host_port=80, port=80)], privileged=True)
    data = Workload(id="b#db", name="db", file="b", live=True, host="b", kind="database", networks=["n2"])
    hosts = [Host(name="a", addresses=["10.0.0.1/24"], listening=[Port(port=22)]), Host(name="b", addresses=["10.0.0.2/24"], listening=[Port(port=22)])]
    t = Topology(workloads=[front, data], networks=[Net(id="n1", name="n1", file="a"), Net(id="n2", name="n2", file="b")], hosts=hosts)
    assert "outside →[port 80] web →[privileged] machine a →[same private network] machine b →[controls its containers] db" in [network.show_path(p) for p in network.attack_paths(t)]
    hosts[1].addresses = ["10.9.0.2/24"]
    assert not any("db" in network.show_path(p) for p in network.attack_paths(t))
    # An overlay network seen from two machines is a single one.
    shared = Topology(workloads=[data], networks=[Net(id="ov", name="mesh", file="b", driver="overlay")])
    assert len(shared.merge(shared.model_copy(update={"workloads": []})).networks) == 1
    assert [f.rule for f in network.check(shared)] == ["NET-OVERLAY"]


def test_diagram_cannot_be_broken_by_names():
    w = Workload(id="x", name='evil"] --> z[" <script>', file="a", networks=["n"], ports=[Port(host_port=1, port=1)])
    text = network.mermaid(Topology(workloads=[w], networks=[Net(id="n", name="n", file="a")]))
    assert "<script>" not in text and 'evil"]' not in text
