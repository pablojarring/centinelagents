"""Modelos de datos del enjambre de auditoría."""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Usage = Literal["confidencialidad", "autenticidad", "integridad", "indeterminado"]


class SourceFile(BaseModel):
    """Un archivo de texto del repositorio analizado."""

    path: str  # relativo a la raíz, con "/"
    lang: str
    text: str
    in_test: bool = False


class CryptoUse(BaseModel):
    """Uso de un algoritmo criptográfico: la unidad del inventario (CBOM)."""

    algorithm: str
    usage: Usage = "indeterminado"
    key_size: int | None = None
    curve: str | None = None


class CodeFinding(BaseModel):
    """Un hallazgo en el código. Con severidad INFO solo alimenta el inventario criptográfico."""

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
    source: Literal["regla", "llm"] = "regla"
    crypto: CryptoUse | None = None
    in_test: bool = False

    # Revisión del escéptico
    verdict: Literal["confirmado", "disputado", "sin_revisar"] = "sin_revisar"
    verdict_reason: str = ""

    # Priorización
    hndl: bool = False
    score: float = 0.0
    priority: str = "P4"
    rationale: str = ""

    @property
    def quantum(self) -> bool:
        return self.rule.startswith("PQC-")


def fingerprint(f: CodeFinding, occurrence: int) -> str:
    """Identificador estable: no cambia si el hallazgo se mueve de línea."""
    code = re.sub(r"\s+", "", f.snippet)
    return hashlib.sha256(f"{f.rule}|{f.file}|{code}|{occurrence}".encode()).hexdigest()[:12]


class Edit(BaseModel):
    """Cambio propuesto: reemplaza `old` por `new` en un archivo (en `line`, si se indica)."""

    finding_id: str
    file: str
    old: str
    new: str
    line: int | None = None
    explanation: str = ""
    risk: Literal["bajo", "requiere_prueba", "migracion_de_datos"] = "requiere_prueba"
    author: Literal["regla", "llm"] = "regla"


class Rejected(BaseModel):
    """Algo que el enjambre descartó, con el motivo. Nada desaparece en silencio."""

    what: str
    where: str
    reason: str


# --- Salidas estructuradas del LLM (planas: los diccionarios libres se degradan en modo JSON schema) ---


class LLMFinding(BaseModel):
    title: str = Field(description="Título breve en español")
    cwe: str = Field(description="Identificador CWE, por ejemplo CWE-89")
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    confidence: Literal["alta", "media", "baja"]
    file: str = Field(description="Ruta exacta del archivo, tal como aparece en la entrada")
    line: int = Field(description="Número de línea donde está la evidencia")
    evidence: str = Field(description="Copia literal de la línea de código vulnerable, sin el número de línea")
    explanation: str = Field(description="Por qué es explotable y con qué impacto, en español")
    remediation: str = Field(description="Cambio concreto sugerido, en español")
    algorithm: str = Field(description="Algoritmo criptográfico implicado (RSA, ECDH, ECDSA…) o cadena vacía")
    usage: Usage = Field(description="Para qué se usa la criptografía; 'indeterminado' si no aplica")


class LLMFindings(BaseModel):
    findings: list[LLMFinding]


class LLMVerdict(BaseModel):
    finding_id: str
    verdict: Literal["confirmado", "refutado"]
    reason: str = Field(description="Razón breve en español, basada en el código mostrado")


class LLMVerdicts(BaseModel):
    verdicts: list[LLMVerdict]


class LLMEdit(BaseModel):
    finding_id: str
    old: str = Field(description="Fragmento literal del archivo a reemplazar; debe aparecer exactamente una vez")
    new: str = Field(description="Fragmento nuevo")
    explanation: str = Field(description="Qué cambia y qué hay que comprobar, en español")
    risk: Literal["bajo", "requiere_prueba", "migracion_de_datos"]


class LLMEdits(BaseModel):
    edits: list[LLMEdit]
