"""Fix suggestions by package ecosystem."""

from __future__ import annotations

from .models import Finding

OS_TYPES = {"debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "photon", "wolfi", "chainguard"}


def _first_fix(fixed: str) -> str:
    return fixed.split(",")[0].strip()


def suggest_fix(f: Finding) -> str:
    if f.malicious:
        return (f"Remove {f.package} {f.installed_version} now and treat every machine that installed it as compromised: change the passwords, "
                "tokens and keys that were on it, and check what it did.")
    if not f.has_fix:
        return "No fixed version yet: mitigate (isolate the component, restrict exposure) and monitor the vendor's advisory."
    v = _first_fix(f.fixed_version or "")
    t = f.pkg_type.lower()
    if t in {"pip", "pipenv", "poetry", "uv", "python-pkg"}:
        return f'Update to {f.package}>={v} (for example: pip install "{f.package}>={v}") and pin the version in the dependency file.'
    if t in {"npm", "yarn", "pnpm", "node-pkg"}:
        return f"Update to {f.package}@{v} (for example: npm install {f.package}@{v})."
    if t in {"gomod", "gobinary"}:
        return f"Update the module: go get {f.package}@v{v.lstrip('v')} && go mod tidy."
    if t in {"jar", "pom", "gradle"}:
        return f"Update the dependency {f.package} to {v} in pom.xml or build.gradle."
    if t in {"cargo"}:
        return f"Update the crate: cargo update -p {f.package} --precise {v}."
    if t in OS_TYPES:
        return f"Operating system package: rebuild with an updated base image or install {f.package} {v} in the Dockerfile."
    return f"Update {f.package} to version {v} or higher."


def remediate_all(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        f.remediation = suggest_fix(f)
    return findings
