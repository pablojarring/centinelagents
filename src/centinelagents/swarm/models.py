"""Data models for the audit swarm."""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Usage = Literal["confidentiality", "authenticity", "integrity", "undetermined"]


class SourceFile(BaseModel):
    """A text file from the analyzed repository."""

    path: str  # relative to the root, with "/"
    lang: str
    text: str
    in_test: bool = False
    live: bool = False  # it comes from a server or a container, not from the repository


class CryptoUse(BaseModel):
    """Use of a cryptographic algorithm: the unit of the inventory (CBOM)."""

    algorithm: str
    usage: Usage = "undetermined"
    key_size: int | None = None
    curve: str | None = None


class CodeFinding(BaseModel):
    """A finding in the code. With INFO severity it only feeds the cryptographic inventory."""

    id: str = ""
    rule: str
    agents: list[str]
    title: str
    cwe: str = ""
    severity: Severity
    confidence: float = 0.8
    file: str
    line: int
    snippet: str = ""
    lang: str = ""
    explanation: str = ""
    remediation: str = ""
    source: Literal["rule", "llm"] = "rule"
    crypto: CryptoUse | None = None
    in_test: bool = False
    scope: Literal["code", "system"] = "code"  # system: observed on a live server or container, there is no file to patch

    # Skeptic review
    verdict: Literal["confirmed", "disputed", "unreviewed"] = "unreviewed"
    verdict_reason: str = ""

    # Prioritization
    hndl: bool = False
    score: float = 0.0
    priority: str = "P4"
    rationale: str = ""

    @property
    def quantum(self) -> bool:
        return self.rule.startswith("PQC-")


def fingerprint(f: CodeFinding, occurrence: int) -> str:
    """Stable identifier: it does not change if the finding moves to another line."""
    code = re.sub(r"\s+", "", f.snippet)
    return hashlib.sha256(f"{f.rule}|{f.file}|{code}|{occurrence}".encode()).hexdigest()[:12]


class Edit(BaseModel):
    """Proposed change: replaces `old` with `new` in a file (at `line`, if given)."""

    finding_id: str
    file: str
    old: str
    new: str
    line: int | None = None
    explanation: str = ""
    risk: Literal["low", "needs_testing", "data_migration"] = "needs_testing"
    author: Literal["rule", "llm"] = "rule"


class Rejected(BaseModel):
    """Something the swarm discarded, with the reason. Nothing disappears silently."""

    what: str
    where: str
    reason: str


# --- Structured LLM outputs (flat: free-form dictionaries degrade in JSON schema mode) ---


class LLMFinding(BaseModel):
    title: str = Field(description="Short title")
    cwe: str = Field(description="CWE identifier, for example CWE-89")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    confidence: Literal["high", "medium", "low"]
    file: str = Field(description="Exact file path, as it appears in the input")
    line: int = Field(description="Line number where the evidence is")
    evidence: str = Field(description="Literal copy of the vulnerable line of code, without the line number")
    explanation: str = Field(description="Why it is exploitable and with what impact")
    remediation: str = Field(description="Concrete suggested change")
    algorithm: str = Field(description="Cryptographic algorithm involved (RSA, ECDH, ECDSA…) or an empty string")
    usage: Usage = Field(description="What the cryptography is used for; 'undetermined' if not applicable")


class LLMFindings(BaseModel):
    findings: list[LLMFinding]


class LLMVerdict(BaseModel):
    finding_id: str
    verdict: Literal["confirmed", "refuted"]
    reason: str = Field(description="Short reason, based on the code shown")


class LLMVerdicts(BaseModel):
    verdicts: list[LLMVerdict]


class LLMEdit(BaseModel):
    finding_id: str
    old: str = Field(description="Literal fragment of the file to replace; it must appear exactly once")
    new: str = Field(description="New fragment")
    explanation: str = Field(description="What changes and what needs to be checked")
    risk: Literal["low", "needs_testing", "data_migration"]


class LLMEdits(BaseModel):
    edits: list[LLMEdit]


class LLMAction(BaseModel):
    tool: Literal["list", "read", "search", "topology"]
    argument: str = Field(description="list: part of a path. read: path, or path:start-end. search: literal text. topology: empty")


class LLMAssessment(BaseModel):
    control: str = Field(description="Identifier of the control, as it appears in the assignment")
    verdict: Literal["holds", "fails", "unclear"]
    file: str = Field(description="File with the proof, or an empty string if it is unclear")
    evidence: str = Field(description="Literal copy of the line that proves it, or an empty string if it is unclear")
    reason: str = Field(description="One sentence: what it guarantees and under what condition, how it fails, or what is missing to know")


class LLMStep(BaseModel):
    actions: list[LLMAction] = Field(description="What to look at next; empty if finished")
    findings: list[LLMFinding] = Field(description="New problems proven in this step")
    assessments: list[LLMAssessment] = Field(description="Conclusions about the assigned controls; each one only once, when known")
    done: bool
