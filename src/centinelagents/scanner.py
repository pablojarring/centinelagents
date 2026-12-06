"""Ejecución de Trivy y normalización de sus resultados."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .models import Finding


class ScannerError(RuntimeError):
    pass


def run_trivy(target: str, image: bool = False, timeout: int = 900) -> dict:
    """Ejecuta Trivy sobre un directorio/repositorio o una imagen Docker y devuelve su JSON."""
    if shutil.which("trivy") is None:
        raise ScannerError(
            "Trivy no está instalado. Instálalo (https://trivy.dev) o usa --from-json con un reporte existente."
        )
    mode = "image" if image else "fs"
    cmd = ["trivy", mode, "--format", "json", "--quiet", "--scanners", "vuln", target]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise ScannerError(proc.stderr.strip() or f"Trivy terminó con código {proc.returncode}")
    return json.loads(proc.stdout)


def load_trivy_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _cvss_score(vuln: dict) -> float | None:
    """Toma el mejor puntaje CVSS disponible (prefiere NVD, luego el del proveedor)."""
    cvss = vuln.get("CVSS") or {}
    ordered = ["nvd"] + [k for k in cvss if k != "nvd"]
    for source in ordered:
        data = cvss.get(source) or {}
        for field in ("V40Score", "V3Score", "V2Score"):
            if data.get(field) is not None:
                return float(data[field])
    return None


def parse_trivy(report: dict) -> list[Finding]:
    """Convierte el JSON de Trivy en hallazgos únicos y normalizados."""
    findings: dict[str, Finding] = {}
    for result in report.get("Results") or []:
        target = result.get("Target", "")
        pkg_type = result.get("Type", "")
        for vuln in result.get("Vulnerabilities") or []:
            finding = Finding(
                cve=vuln.get("VulnerabilityID", "UNKNOWN"),
                package=vuln.get("PkgName", ""),
                installed_version=vuln.get("InstalledVersion", ""),
                fixed_version=vuln.get("FixedVersion") or None,
                severity=(vuln.get("Severity") or "UNKNOWN").upper(),
                cvss=_cvss_score(vuln),
                title=vuln.get("Title", ""),
                target=target,
                pkg_type=pkg_type,
            )
            findings.setdefault(finding.key, finding)
    return list(findings.values())
