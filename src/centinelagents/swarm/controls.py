"""Security controls to answer for, one by one: what each guarantees, against whom, and how we know.

The list follows the topics of an information security course (threat modelling, applied cryptography, network and web
security, supply chain, language model applications and privacy). A control is never declared "secure": the best possible
state without a quoted proof is that no failures were found.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

from ..models import Finding
from .models import CodeFinding, SourceFile

State = Literal["fails", "holds", "no failures found", "not assessed", "not applicable"]
PROPERTIES = ("confidentiality", "integrity", "authentication", "authorization", "availability", "accountability", "privacy", "ai safety")

# What a file does, from its text. Used to decide what applies, who reviews it and what goes first.
SIGNALS: dict[str, re.Pattern[str]] = {k: re.compile(v) for k, v in {
    "crypto": r"(?i)\b(?:aes|rsa|cipher|encrypt|decrypt|hmac|ecdsa|ecdh|ed25519|x25519|hashlib|createhash|messagedigest|crypto)\b",
    "password": r"(?i)passw(?:or)?d|bcrypt|argon2|scrypt|pbkdf2|\blogin\b|sign_?in\b",
    "token": r"(?i)\bjwt\b|jsonwebtoken|\boauth|session_?id|set_?cookie|bearer\b|\bjose\b",
    "tls": r"(?i)\btls\b|\bssl|https?://|certificate|x509|mtls",
    "web": r"@\w+\.(?:route|get|post|put|patch|delete)\(|\b(?:app|router)\.(?:get|post|put|patch|delete|use)\(|BaseHTTPRequestHandler|@(?:Get|Post|Put|Delete|Request)Mapping"
           r"|http\.HandleFunc|urlpatterns|\bAPIRouter\b|HttpServlet|\[Http(?:Get|Post|Put|Delete)|\$_(?:GET|POST|REQUEST)|gin\.(?:Default|New)\(|\brequest\.(?:args|form|json|values|cookies|files|GET|POST|query_params)\b|\breq\.(?:body|query|params|cookies)\b|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE)\b",
    "sql": r"(?i)\.execute\(|\bselect\s+.{1,80}\sfrom\s|\binsert\s+into\s|createquery|\.query\(|sequelize|prisma|sqlalchemy|\borm\b|mongoose",
    "command": r"\bsubprocess\b|os\.system|child_process|exec\.Command|Runtime\.getRuntime|shell_exec|\bpopen\b",
    "ai": r"(?i)\b(?:openai|anthropic|langchain|langgraph|ollama|litellm|llama_?index|chatcompletion|system_?prompt|bedrock-runtime|generativeai)\b",
    "rag": r"(?i)\b(?:vector_?store|embeddings?|retriever|pgvector|pinecone|chromadb|faiss|qdrant|weaviate|similarity_search)\b",
    "agent_tools": r"(?i)\bbind_tools\b|\btool_calls?\b|@tool\b|\btools\s*[=:]\s*[\[{]|function_call|\bmcp\b.{0,20}server",
    "personal": r"(?i)\b(?:email|phone|birth_?date|date_of_birth|ssn|cedula|passport|national_id|address_line|gender|diagnosis|patient|medical_record|salary)\b",
    "decision": r"(?i)\b(?:credit_?score|risk_?score|loan|eligib\w+|approve_?\w*|reject_application|hiring|candidate_score|fraud_?score)\b|predict_proba",
    "logging": r"(?i)\blog(?:ger|ging)?\.(?:info|warn|warning|error|debug|exception)|console\.(?:log|error|warn)|winston|log4j|slog\.",
}.items()}


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    week: int
    property: str
    guarantee: str  # always conditional: "X, provided Y"
    adversary: str
    question: str  # what an investigator has to answer reading the code
    rules: tuple[str, ...]  # prefixes of the rules that show it fails
    cwes: tuple[str, ...] = ()
    applies: tuple[str, ...] = ()  # signals; "infra", "live" and "deps" come from the inventory; empty = always
    judged_by_rules: bool = True  # False: the rules see part of it at most, so silence proves nothing


CONTROLS = (
    Control("least-privilege", "Least privilege and isolation", 1, "authorization", "a compromised component only reaches what it needs, provided the limits are set outside it",
            "whoever already controls one service", "Which component has more permissions than it uses, and what would it reach if it were compromised?",
            ("CTR-", "K8S-RBAC", "TF-IAM", "HST-SUDO", "HST-GROUP", "HST-UID0", "HST-SUID", "HST-WRITABLE", "CFG-DOCKER-ROOT", "NET-TAKEOVER"), ("CWE-250", "CWE-269", "CWE-732"), ("infra", "live")),
    Control("fail-safe", "Fail-safe defaults", 1, "authorization", "an error or a missing value denies access, provided every path has a default denial",
            "whoever provokes an error", "Is there an except, default value or missing configuration that lets the request through instead of blocking it?",
            ("CFG-DEBUG", "SRV-NOAUTH", "HST-SSH-EMPTY"), ("CWE-636", "CWE-755", "CWE-703", "CWE-489"), ("web", "token", "password"), False),
    Control("secrets", "Secrets management", 1, "confidentiality", "the security depends only on the key, provided the key is not next to the code (Kerckhoffs)",
            "whoever reads the repository or the environment", "Where does each secret come from, who can read it and how is it rotated?",
            ("SEC-", "CTR-ENV", "K8S-SECRET", "HST-KEYPERM"), ("CWE-798", "CWE-321", "CWE-522", "CWE-312")),
    Control("randomness", "Randomness and keys", 2, "confidentiality", "a key cannot be guessed, provided it comes from a cryptographic generator and is not reused",
            "whoever can predict or compare keys", "Is any token, key or identifier generated in a predictable way or reused?",
            ("CRY-RANDOM", "CRY-SHARED-PRIME"), ("CWE-330", "CWE-338", "CWE-331"), ("crypto", "token", "password")),
    Control("encryption", "Symmetric encryption and modes", 3, "confidentiality", "the content is hidden, provided the nonce never repeats under the same key",
            "whoever sees many encrypted messages", "How is each nonce generated and can it be repeated after a restart or between machines?",
            ("CRY-ECB", "CRY-CIPHER", "CRY-NONCE", "TF-PLAIN"), ("CWE-323", "CWE-329", "CWE-311"), ("crypto",)),
    Control("integrity", "Integrity: MAC and authenticated encryption", 3, "integrity", "a change is detected, provided the tag is verified before using the data",
            "whoever can modify messages", "Is there encrypted or signed data that is used before, or without, verifying it?",
            ("CRY-UNAUTH", "CRY-MAC", "CRY-HASH", "INJ-DESER", "CFG-PIPE-SH"), ("CWE-353", "CWE-354", "CWE-345", "CWE-328"), ("crypto",)),
    Control("side-channels", "Constant-time comparison", 4, "confidentiality", "the response does not reveal how close a guess was, provided the comparison takes the same time always",
            "whoever can measure response times", "Is a secret compared, or an error message chosen, in a way that depends on its content?",
            ("CRY-TIMING",), ("CWE-208", "CWE-203"), ("crypto", "token", "password")),
    Control("post-quantum", "Resistance to quantum computers", 4, "confidentiality", "what is captured today will not be read tomorrow, provided the exchange is hybrid with ML-KEM",
            "whoever stores traffic until they have a quantum computer", "Which long-lived data is protected only by RSA, Diffie-Hellman or elliptic curves?",
            ("PQC-",), (), ("crypto", "tls", "live")),
    Control("identity", "Identity of the other end: TLS and certificates", 5, "authentication", "you talk to who you think, provided the certificate is verified against a trusted root",
            "whoever is in the middle of the connection", "Is there a connection, internal ones included, that does not check who it talks to?",
            ("CRY-TLS", "CRY-DH-AUTH", "CRT-EXPIRY", "NET-CLEAR"), ("CWE-295", "CWE-322", "CWE-319", "CWE-326"), ("tls", "infra", "live")),
    Control("network", "Network segmentation and exposure", 5, "confidentiality", "an internal service is not reachable from outside, provided nothing publishes its port and the networks are separate",
            "whoever is on the Internet or in a neighboring container", "Which path does an attacker have from the exposed service to the data, and which link should not exist?",
            ("NET-", "SRV-", "HST-FIREWALL", "HST-SSH"), ("CWE-668", "CWE-653", "CWE-284", "CWE-306"), ("infra", "live")),
    Control("injection", "Separation of code and data", 6, "integrity", "the data cannot become instructions, provided it travels as a parameter and not as text",
            "any user who sends data", "Is there a route from an external input to a query, command, path, URL or HTML that is not parameterized?",
            ("INJ-", "CFG-GHA-INJ"), ("CWE-89", "CWE-78", "CWE-79", "CWE-94", "CWE-95", "CWE-1336", "CWE-22", "CWE-918", "CWE-502", "CWE-77", "CWE-611"), ("web", "sql", "command")),
    Control("access-control", "Access control on each object", 6, "authorization", "a user only touches what is theirs, provided it is checked on the server in each operation",
            "a legitimate user who changes an identifier", "Does each operation check that the object belongs to whoever asks, or does it trust the identifier it receives?",
            (), ("CWE-862", "CWE-863", "CWE-639", "CWE-285", "CWE-425", "CWE-287"), ("web",), False),
    Control("detection", "Record and detection", 7, "accountability", "an attack leaves a trace someone sees, provided the important events are recorded and reviewed",
            "whoever is already inside and does not want to be seen", "Are failed logins, denied access and administrative changes recorded? Is there any error that is silenced?",
            ("HST-LOG",), ("CWE-778", "CWE-390", "CWE-223"), ("web", "password", "live"), False),
    Control("availability", "Availability and limits", 7, "availability", "one client cannot exhaust the service, provided every resource has a limit",
            "whoever sends many or very large requests", "Is there any operation without a limit on time, size or frequency that an external user can trigger?",
            ("AVL-",), ("CWE-400", "CWE-770", "CWE-307", "CWE-1333"), ("web",), False),
    Control("supply-chain", "Supply chain", 8, "integrity", "what runs is what was reviewed, provided version, hash and origin are pinned",
            "whoever publishes a package with your name or changes a tag", "Does any step install or run something identified only by its name?",
            ("SUP-", "HST-UPDATES", "HST-EOL", "HST-REBOOT", "PQC-DEP"), ("CWE-1357", "CWE-494", "CWE-829", "CWE-427", "CWE-1104"), ("deps", "infra", "live")),
    Control("sessions", "Sessions and tokens", 8, "authentication", "only the server can create a valid token, provided it sets the algorithm and verifies the signature",
            "whoever sends a token made by themselves", "Who decides the token's algorithm, how long does it last and can it be revoked?",
            ("CRY-JWT", "AUTH-COOKIE"), ("CWE-347", "CWE-613", "CWE-384", "CWE-1004"), ("token",)),
    Control("passwords", "Password storage", 8, "authentication", "a leaked database does not give the passwords, provided the hash is slow and has a salt",
            "whoever obtains a copy of the database", "How are passwords stored and how are attempts limited?",
            ("CRY-PWHASH",), ("CWE-916", "CWE-256", "CWE-759", "CWE-521"), ("password",)),
    Control("prompt-injection", "Prompt injection", 9, "ai safety", "text from others does not give orders to the model — there is no complete guarantee, only containment",
            "whoever writes a message, web page or document the model reads", "What untrusted text reaches the model, and what is done with its answer without checking it?",
            ("AI-SECRET", "AI-INJECTION"), ("CWE-1427", "CWE-77", "CWE-1426"), ("ai",)),
    Control("retrieval", "Access control in retrieval (RAG)", 10, "authorization", "the model only sees documents that the user can see, provided the filter is applied in the search",
            "a user who asks about someone else's documents", "Does the document search filter by the permissions of whoever asks, before the model sees them?",
            (), ("CWE-862", "CWE-863", "CWE-200"), ("rag",), False),
    Control("agency", "Limited agency of the model", 10, "authorization", "a fooled model cannot do harm, provided the permissions are applied by code outside it",
            "whoever manages to manipulate the model", "Which tools can the model use, who authorizes each call and which ones cannot be undone?",
            ("AI-AGENCY",), ("CWE-250", "CWE-862", "CWE-441"), ("agent_tools",)),
    Control("privacy", "Re-identification and minimization", 11, "privacy", "nobody can be singled out, provided no combination of fields is unique and the sensitive value varies",
            "whoever has another data source with names", "Which personal data is stored or shared, is all of it needed and could it identify someone when combined?",
            ("PRI-",), ("CWE-359", "CWE-532", "CWE-200", "CWE-201"), ("personal", "dataset")),
    Control("data-rights", "Purpose, retention and deletion of personal data", 12, "privacy", "the data is used for what the person accepted, provided the purpose, period and deletion are in the code",
            "the organization itself", "Is there a purpose, a retention period and a way to delete a person's data? Is it sent to third parties?",
            (), ("CWE-359", "CWE-212"), ("personal",), False),
    Control("automated-decision", "Automated decisions about people", 12, "privacy", "a person can object to a decision, provided a human can review it and the reason is recorded",
            "the organization itself", "Is a decision about a person made without human review, or with fields that act as a proxy for a protected group?",
            (), ("CWE-1039",), ("decision",), False),
)
BY_ID = {c.id: c for c in CONTROLS}


class Assessment(BaseModel):
    """What an investigator concluded about a control, with a quote already checked against the file."""

    control: str
    verdict: Literal["holds", "fails", "unclear"]
    file: str = ""
    line: int = 0
    evidence: str = ""
    reason: str = ""


class ControlResult(BaseModel):
    control: str
    state: State
    findings: int = 0
    worst: str = ""  # priority
    evidence: str = ""


def signals_of(sf: SourceFile) -> set[str]:
    if sf.lang in {"data", "json", "pem", "xml", "requirements", "gomod"}:
        return set()
    if sf.lang in {"conf", "yaml", "docker"}:  # a configuration names many things that it does not do
        return {name for name in ("tls", "password", "token") if SIGNALS[name].search(sf.text)}
    return {name for name, rx in SIGNALS.items() if rx.search(sf.text)}


def applicable(present: Iterable[str]) -> list[Control]:
    have = set(present)
    return [c for c in CONTROLS if not c.applies or have & set(c.applies)]


def control_of(f: CodeFinding) -> str | None:
    """The control a finding shows to be failing. The rule decides; with an LLM finding, its CWE."""
    for c in CONTROLS:
        if any(f.rule.startswith(r) for r in c.rules):
            return c.id
    if f.agents and f.agents[0] in {"ai", "privacy"}:
        order = {"ai": ("prompt-injection", "agency", "retrieval"), "privacy": ("privacy", "data-rights")}[f.agents[0]]
        return next((i for i in order if f.cwe in BY_ID[i].cwes), order[0])
    return next((c.id for c in CONTROLS if f.cwe and f.cwe in c.cwes), None)


def scorecard(findings: list[CodeFinding], present: Iterable[str], assessments: list[Assessment], packages: list[Finding] = ()) -> list[ControlResult]:
    apply = {c.id for c in applicable(present)}
    out = []
    for c in CONTROLS:
        # An INFO or LOW finding is noted, but alone it does not make a control fail.
        mine = [f for f in findings if not f.in_test and control_of(f) == c.id]
        serious = [f for f in mine if f.severity != "LOW" and f.verdict != "disputed"]
        opinions = [a for a in assessments if a.control == c.id]
        failed = next((a for a in opinions if a.verdict == "fails"), None)
        held = [a for a in opinions if a.verdict == "holds"]
        if serious or failed:
            top = min(serious, key=lambda f: (f.priority, -f.score)) if serious else None
            where = f"`{top.file}:{top.line}` {top.title}" if top else f"`{failed.file}:{failed.line}` {failed.reason}"
            out.append(ControlResult(control=c.id, state="fails", findings=len(serious) or 1, worst=top.priority if top else "", evidence=where))
        elif c.id == "supply-chain" and (bad := sorted((p for p in packages if p.priority in {"P1", "P2"}), key=lambda p: p.priority)):
            out.append(ControlResult(control=c.id, state="fails", findings=len(bad), worst=bad[0].priority,
                                     evidence=f"`{bad[0].target}` installs {bad[0].package} {bad[0].installed_version}, which has {bad[0].cve}"))
        elif c.id not in apply:
            out.append(ControlResult(control=c.id, state="not applicable", evidence="nothing of this kind was found"))
        elif held and not any(a.verdict == "unclear" for a in opinions):
            out.append(ControlResult(control=c.id, state="holds", evidence=f"`{held[0].file}:{held[0].line}` {held[0].reason}"))
        elif c.judged_by_rules:
            out.append(ControlResult(control=c.id, state="no failures found", evidence=f"{len(mine)} minor" if mine else "only what the rules can see"))
        else:
            why = next((a.reason for a in opinions if a.verdict == "unclear"), "the rules cannot judge it: it needs an LLM or a person")
            out.append(ControlResult(control=c.id, state="not assessed", evidence=why))
    return out
