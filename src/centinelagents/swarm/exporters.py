"""Formatos de intercambio: SARIF para GitHub Code Scanning y CBOM (CycloneDX 1.6) para el inventario criptográfico."""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from .. import __version__
from .catalog import ALGORITHMS
from .models import CodeFinding

URL = "https://github.com/pablojarring/centinelagents"
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.5"}


def to_sarif(findings: list[CodeFinding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule, {
            "id": f.rule,
            "shortDescription": {"text": f.title},
            "fullDescription": {"text": f.explanation or f.title},
            "help": {"text": f.remediation or f.title},
            "properties": {
                "security-severity": _SCORE[f.severity],
                "tags": ["security"] + ([f"external/cwe/{f.cwe.lower()}"] if re.fullmatch(r"CWE-\d+", f.cwe) else [])
                + (["post-quantum"] if f.quantum else []),
            },
        })
        results.append({
            "ruleId": f.rule,
            "level": _LEVEL[f.severity],
            "message": {"text": f"[{f.priority}] {f.title}. {f.explanation} Corrección: {f.remediation}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(f.file)}, "region": {"startLine": f.line}}}],
            "partialFingerprints": {"centinelId/v1": f.id},
            "properties": {"priority": f.priority, "agents": f.agents, "verdict": f.verdict, "confidence": f.confidence},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CentinelAgents", "version": __version__, "informationUri": URL, "rules": list(rules.values())}},
            "results": results,
        }],
    }


def to_cbom(assets: list[CodeFinding], target: str) -> dict:
    """Inventario criptográfico: qué algoritmos se usan, dónde y cuáles resisten un ataque cuántico."""
    groups: dict[tuple, list[CodeFinding]] = {}
    for f in assets:
        if f.crypto and not f.in_test:
            groups.setdefault((f.crypto.algorithm, f.crypto.key_size, f.crypto.curve), []).append(f)
    components = []
    for (algorithm, size, curve), items in sorted(groups.items(), key=lambda kv: tuple(str(x or "") for x in kv[0])):
        info = ALGORITHMS[algorithm]
        name = "-".join(str(x) for x in (algorithm, size, curve) if x)
        props: dict = {"primitive": info.primitive, "nistQuantumSecurityLevel": info.level}
        parameter = size or (re.search(r"\d+$", algorithm) or [None])[0]
        if parameter:
            props["parameterSetIdentifier"] = str(parameter)
        if curve:
            props["curve"] = curve
        if algorithm == "AES-ECB":
            props["mode"] = "ecb"
        if info.functions:
            props["cryptoFunctions"] = list(info.functions)
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto/{name}",
            "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
            "evidence": {"occurrences": [{"location": f.file, "line": f.line} for f in items]},
            "properties": [
                {"name": "centinel:estadoCuantico", "value": info.status},
                {"name": "centinel:usos", "value": ",".join(sorted({f.crypto.usage for f in items}))},
            ],
        })
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "centinelagents", "version": __version__}]},
            "component": {"type": "application", "name": target or "repositorio"},
        },
        "components": components,
    }
