"""Priorización y plan de migración poscuántica.

Usa la desigualdad de Mosca: si X + Y > Z hay que empezar ya, donde
  X = años que los datos deben seguir siendo confidenciales,
  Y = años que tomará la migración,
  Z = años hasta que exista un ordenador cuántico capaz de romper RSA y curvas elípticas.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from .catalog import ALGORITHMS, DEPRECATED_AFTER, DISALLOWED_AFTER
from .models import CodeFinding

_WEIGHT = {"CRITICAL": 66.0, "HIGH": 52.0, "MEDIUM": 35.0, "LOW": 17.0, "INFO": 0.0}
PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


@dataclass(frozen=True)
class Mosca:
    data_years: int = 10
    migration_years: int = 3
    crqc_year: int = 2035
    now: int = field(default_factory=lambda: datetime.now(timezone.utc).year)

    @property
    def exposed_until(self) -> int:
        """Año hasta el que los datos cifrados al final de la migración deben seguir siendo secretos."""
        return self.now + self.migration_years + self.data_years

    @property
    def violated(self) -> bool:
        return self.exposed_until > self.crqc_year

    @property
    def latest_start(self) -> int:
        """Último año para empezar sin que los datos queden expuestos."""
        return self.crqc_year - self.data_years - self.migration_years

    def explain(self) -> str:
        head = (f"Los datos deben seguir secretos {self.data_years} años y migrar tomará {self.migration_years}: "
                f"hasta {self.exposed_until}. Se asume un ordenador cuántico capaz hacia {self.crqc_year}.")
        if self.violated:
            return head + (" **No hay margen:** lo que se cifra hoy con criptografía clásica podrá leerse antes de "
                           f"dejar de ser sensible. Había que empezar en {self.latest_start}.")
        return head + f" Hay margen si la migración empieza a más tardar en {self.latest_start}."


def _priority(score: float) -> str:
    return "P1" if score >= 55 else "P2" if score >= 40 else "P3" if score >= 25 else "P4"


def prioritize(findings: list[CodeFinding], mosca: Mosca) -> list[CodeFinding]:
    """Puntaje determinista. El LLM solo influye a través del veredicto del escéptico, y con límites."""
    for f in findings:
        reasons = [f"severidad {f.severity}"]
        score = _WEIGHT[f.severity] * (0.5 + 0.5 * f.confidence)
        f.hndl = f.quantum and f.severity != "LOW" and f.crypto is not None and f.crypto.usage == "confidencialidad"
        if f.hndl:
            if mosca.violated:
                score += 20
                reasons.append("riesgo retroactivo: lo capturado hoy podrá descifrarse")
            else:
                score += 8
                reasons.append("riesgo retroactivo, todavía dentro del margen de migración")
        elif f.quantum and f.severity != "LOW" and mosca.now + mosca.migration_years > DEPRECATED_AFTER:
            score += 8
            reasons.append(f"la migración terminaría después del plazo de NIST de {DEPRECATED_AFTER}")
        if f.verdict == "confirmado":
            score += 8
            reasons.append("confirmado por el agente escéptico")
        elif f.verdict == "disputado":
            score -= 15
            reasons.append("disputado por el agente escéptico")
        if len(f.agents) > 1:
            score += 3
            reasons.append(f"detectado por {len(f.agents)} agentes")
        if f.in_test:
            score *= 0.4
            reasons.append("está en código de pruebas o ejemplos")
        f.score = round(max(0.0, min(score, 100.0)), 1)
        f.priority = _priority(f.score)
        # Equivalente a la regla de CISA KEV: ningún veredicto del modelo puede rebajar esto.
        if not f.in_test and f.source == "regla" and ((f.hndl and mosca.violated) or f.rule in {"SEC-KEY", "SEC-TOKEN"}):
            f.priority = "P1"
        f.rationale = "; ".join(reasons).capitalize() + "."
    return sorted(findings, key=lambda f: (PRIORITY_ORDER[f.priority], -f.score, f.file, f.line))


def readiness(assets: list[CodeFinding]) -> tuple[int, int]:
    """(usos asimétricos resistentes, usos asimétricos totales) fuera de pruebas."""
    asym = [f for f in assets if f.crypto and not f.in_test and
            ALGORITHMS[f.crypto.algorithm].primitive in {"pke", "signature", "key-agree", "kem", "combiner", "other"}]
    return sum(ALGORITHMS[f.crypto.algorithm].status == "resistente" for f in asym), len(asym)


# --- Recetas por lenguaje ---
# Las versiones mínimas son las que incorporan los algoritmos en la biblioteca estándar o de referencia.

RECIPES: dict[tuple[str, str], str] = {
    ("python", "kex"): "`cryptography>=48`: copia el kit con `centinel pqc-kit` y usa `cifrar`/`descifrar` "
                       "(HPKE con ML-KEM-768 + X25519). El parámetro `legado` permite leer los datos antiguos durante la transición.",
    ("python", "sig"): "`cryptography>=48`: `ClaveFirma` del kit firma con Ed25519 + ML-DSA-65.",
    ("go", "kex"): "Go ≥ 1.26: `hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), info, msg)` con `hpke.MLKEM768X25519()`. "
                   "En TLS basta Go ≥ 1.24 sin fijar `CurvePreferences`.",
    ("go", "sig"): "Go ≥ 1.27: `crypto/mldsa` con `mldsa.MLDSA65()`.",
    ("java", "kex"): "JDK ≥ 24: `KeyPairGenerator.getInstance(\"ML-KEM-768\")` y `KEM.getInstance(\"ML-KEM\")`, combinando el "
                     "secreto con el de X25519 mediante un KDF. En JDK anteriores, Bouncy Castle.",
    ("java", "sig"): "JDK ≥ 24: `Signature.getInstance(\"ML-DSA\")` con claves `ML-DSA-65`.",
    ("javascript", "kex"): "Node ≥ 24.7 (OpenSSL 3.5): `crypto.encapsulate()`/`decapsulate()` con claves `ml-kem-768`, "
                           "combinando el secreto con el de X25519 mediante HKDF. En el navegador, `@noble/post-quantum`.",
    ("javascript", "sig"): "Node ≥ 24.7: `crypto.sign()`/`verify()` con claves `ml-dsa-65`.",
    ("csharp", "kex"): ".NET ≥ 10: `System.Security.Cryptography.MLKem`.",
    ("csharp", "sig"): ".NET ≥ 10: `System.Security.Cryptography.MLDsa`.",
    ("rust", "kex"): "`aws-lc-rs` (ML-KEM) o `rustls` con el grupo X25519MLKEM768.",
    ("rust", "sig"): "`aws-lc-rs` o el crate `ml-dsa` de RustCrypto.",
    ("c", "kex"): "OpenSSL ≥ 3.5: `EVP_PKEY_encapsulate` con `ML-KEM-768`, o el grupo TLS X25519MLKEM768.",
    ("c", "sig"): "OpenSSL ≥ 3.5: `EVP_PKEY_sign_message_*` con `ML-DSA-65`.",
    ("php", "kex"): "PHP no trae ML-KEM en su API: delega el cifrado en un servicio o KMS que lo soporte.",
    ("ruby", "kex"): "La gema openssl no expone una API estable de ML-KEM: delega en un servicio o KMS que lo soporte.",
    ("conf", "kex"): "nginx/HAProxy con OpenSSL ≥ 3.5: TLS 1.3 y grupo X25519MLKEM768 primero. OpenSSH ≥ 9.9: mlkem768x25519-sha256.",
}


@dataclass
class Wave:
    name: str
    goal: str
    deadline: str
    done_when: str
    findings: list[CodeFinding]
    recipes: list[str] = field(default_factory=list)


def build_plan(findings: list[CodeFinding], mosca: Mosca) -> list[Wave]:
    """Orden de trabajo: primero lo que ya es explotable, luego lo retroactivo, luego las firmas."""
    live = [f for f in findings if not f.in_test]

    def recipes(items: list[CodeFinding], kind: str) -> list[str]:
        langs = sorted({f.lang for f in items})
        return [f"**{lang}**: {RECIPES[(lang, kind)]}" for lang in langs if (lang, kind) in RECIPES]

    classic = [f for f in live if not f.quantum and f.priority in {"P1", "P2"}]
    blockers = [f for f in live if f.rule == "PQC-DEP"]
    channel = [f for f in live if f.rule in {"PQC-TLS", "PQC-SSH"}]
    kex = [f for f in live if f.rule == "PQC-KEX" and f.severity != "LOW"]
    unknown = [f for f in live if f.rule == "PQC-KEY"]
    sig = [f for f in live if f.rule in {"PQC-SIG", "PQC-CERT"} and (f.severity != "LOW" or f.rule == "PQC-CERT")]
    now = mosca.now
    waves = [
        Wave("Cerrar lo explotable hoy", "Vulnerabilidades clásicas de prioridad P1 y P2. La criptografía poscuántica "
             "no sirve de nada si la clave está en el repositorio o el certificado no se verifica.",
             "de inmediato", "Ningún hallazgo clásico P1 abierto y secretos rotados.", classic),
        Wave("Quitar bloqueos", "Actualizar bibliotecas y versiones de lenguaje que no soportan ML-KEM ni ML-DSA, y "
             "decidir para qué se usa cada clave ambigua.", f"primer trimestre de {now + 1}",
             "Todas las dependencias criptográficas soportan FIPS 203 y 204.", blockers + unknown),
        Wave("Canales híbridos", "TLS y SSH con intercambio X25519 + ML-KEM-768. Es el cambio con mejor relación entre "
             "protección y esfuerzo: se negocia, así que los clientes antiguos siguen funcionando.", f"{now + 1}",
             "Las conexiones negocian X25519MLKEM768 (compruébalo con `openssl s_client` ≥ 3.5).", channel,
             recipes(channel, "kex")),
        Wave("Datos y claves de larga vida", "Reemplazar RSA, DH y ECDH en el cifrado propio por un KEM híbrido, y volver a "
             "cifrar los datos guardados que sigan siendo sensibles.", f"{min(now + mosca.migration_years, DEPRECATED_AFTER)}",
             "No quedan escrituras en formato clásico y los datos históricos sensibles están cifrados de nuevo.", kex,
             recipes(kex, "kex")),
        Wave("Firmas y certificados", "Pasar a ML-DSA, híbrido durante la transición. Empezar por firmware, actualizaciones "
             "y raíces de confianza, que deben seguir siendo válidas más años.", f"{DEPRECATED_AFTER}",
             "Toda firma nueva de larga vida incluye ML-DSA o SLH-DSA.", sig, recipes(sig, "sig")),
    ]
    waves = [w for w in waves if w.findings]
    if any(w.name != "Cerrar lo explotable hoy" for w in waves):
        waves.append(Wave("Retirar lo clásico", "Eliminar las rutas de compatibilidad y los algoritmos vulnerables.",
                          f"antes de {DISALLOWED_AFTER}", "El inventario criptográfico no contiene algoritmos vulnerables a Shor.", []))
    return waves
