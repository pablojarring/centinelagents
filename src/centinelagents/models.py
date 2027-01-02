"""Data models shared by the whole pipeline."""

from __future__ import annotations

from pydantic import BaseModel, Field

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


class Finding(BaseModel):
    """A vulnerability found in a package of a scanned target."""

    cve: str
    package: str
    installed_version: str
    fixed_version: str | None = None
    severity: str = "UNKNOWN"
    cvss: float | None = None
    title: str = ""
    target: str = ""
    pkg_type: str = ""
    aliases: list[str] = Field(default_factory=list)  # other names of the same vulnerability
    published: str = ""
    used_in: list[str] = Field(default_factory=list)  # where the code imports it ("file:line"); empty if it was not checked

    # Enrichment
    in_kev: bool = False
    kev_ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None

    # Prioritization
    risk_score: float = 0.0
    priority: str = "P4"
    rationale: str = ""

    # Remediation
    remediation: str = ""

    @property
    def key(self) -> str:
        return f"{self.cve}|{self.package}|{self.installed_version}|{self.target}"

    @property
    def malicious(self) -> bool:
        """The package itself is the attack (OpenSSF identifiers)."""
        return self.cve.startswith("MAL-")

    @property
    def has_fix(self) -> bool:
        return bool(self.fixed_version)


class AgentReview(BaseModel):
    """Structured output of the prioritization agent for one finding."""

    cve: str = Field(description="CVE identifier reviewed")
    priority: str = Field(description="Final priority: P1, P2, P3 or P4")
    rationale: str = Field(description="Short justification, for the security team")


class AgentReviewBatch(BaseModel):
    reviews: list[AgentReview]
