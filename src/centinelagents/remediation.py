"""Sugerencias de corrección por ecosistema de paquetes."""

from __future__ import annotations

from .models import Finding

OS_TYPES = {"debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "photon", "wolfi", "chainguard"}


def _first_fix(fixed: str) -> str:
    return fixed.split(",")[0].strip()


def suggest_fix(f: Finding) -> str:
    if not f.has_fix:
        return "Sin versión corregida todavía: mitigar (aislar el componente, restringir exposición) y monitorear el aviso del proveedor."
    v = _first_fix(f.fixed_version or "")
    t = f.pkg_type.lower()
    if t in {"pip", "pipenv", "poetry", "uv", "python-pkg"}:
        return f'Actualizar a {f.package}>={v} (por ejemplo: pip install "{f.package}>={v}") y fijar la versión en el archivo de dependencias.'
    if t in {"npm", "yarn", "pnpm", "node-pkg"}:
        return f"Actualizar a {f.package}@{v} (por ejemplo: npm install {f.package}@{v})."
    if t in {"gomod", "gobinary"}:
        return f"Actualizar el módulo: go get {f.package}@v{v.lstrip('v')} && go mod tidy."
    if t in {"jar", "pom", "gradle"}:
        return f"Actualizar la dependencia {f.package} a {v} en pom.xml o build.gradle."
    if t in {"cargo"}:
        return f"Actualizar el crate: cargo update -p {f.package} --precise {v}."
    if t in OS_TYPES:
        return f"Paquete del sistema operativo: reconstruir con una imagen base actualizada o instalar {f.package} {v} en el Dockerfile."
    return f"Actualizar {f.package} a la versión {v} o superior."


def remediate_all(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        f.remediation = suggest_fix(f)
    return findings
