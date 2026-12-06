"""Modelos de datos compartidos por todo el pipeline."""

from __future__ import annotations

from pydantic import BaseModel, Field

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


class Finding(BaseModel):
    """Una vulnerabilidad encontrada en un paquete de un objetivo escaneado."""

    cve: str
    package: str
    installed_version: str
    fixed_version: str | None = None
    severity: str = "UNKNOWN"
    cvss: float | None = None
    title: str = ""
    target: str = ""
    pkg_type: str = ""

    # Enriquecimiento
    in_kev: bool = False
    kev_ransomware: bool = False
    epss: float | None = None
    epss_percentile: float | None = None

    # Priorización
    risk_score: float = 0.0
    priority: str = "P4"
    rationale: str = ""

    # Remediación
    remediation: str = ""

    @property
    def key(self) -> str:
        return f"{self.cve}|{self.package}|{self.installed_version}|{self.target}"

    @property
    def has_fix(self) -> bool:
        return bool(self.fixed_version)


class AgentReview(BaseModel):
    """Salida estructurada del agente de priorización para un hallazgo."""

    cve: str = Field(description="Identificador CVE revisado")
    priority: str = Field(description="Prioridad final: P1, P2, P3 o P4")
    rationale: str = Field(description="Justificación breve en español, para el equipo de seguridad")


class AgentReviewBatch(BaseModel):
    reviews: list[AgentReview]
