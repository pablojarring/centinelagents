"""Prioritization and post-quantum migration plan.

Uses Mosca's inequality: if X + Y > Z you have to start now, where
  X = years the data must remain confidential,
  Y = years the migration will take,
  Z = years until a quantum computer capable of breaking RSA and elliptic curves exists.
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
        """Year until which data encrypted at the end of the migration must remain secret."""
        return self.now + self.migration_years + self.data_years

    @property
    def violated(self) -> bool:
        return self.exposed_until > self.crqc_year

    @property
    def latest_start(self) -> int:
        """Last year to start without leaving the data exposed."""
        return self.crqc_year - self.data_years - self.migration_years

    def explain(self) -> str:
        head = (f"The data must stay secret for {self.data_years} years and migrating will take {self.migration_years}: "
                f"until {self.exposed_until}. A capable quantum computer is assumed around {self.crqc_year}.")
        if self.violated:
            return head + (" **There is no margin:** what is encrypted today with classical cryptography could be read before "
                           f"it stops being sensitive. The migration should have started in {self.latest_start}.")
        return head + f" There is margin if the migration starts in {self.latest_start} at the latest."


def _priority(score: float) -> str:
    return "P1" if score >= 55 else "P2" if score >= 40 else "P3" if score >= 25 else "P4"


def prioritize(findings: list[CodeFinding], mosca: Mosca) -> list[CodeFinding]:
    """Deterministic score. The LLM only has influence through the skeptic's verdict, and within limits."""
    for f in findings:
        reasons = [f"{f.severity} severity"]
        score = _WEIGHT[f.severity] * (0.5 + 0.5 * f.confidence)
        f.hndl = f.quantum and f.severity != "LOW" and f.crypto is not None and f.crypto.usage == "confidentiality"
        if f.hndl:
            if mosca.violated:
                score += 20
                reasons.append("retroactive risk: what is captured today can be decrypted later")
            else:
                score += 8
                reasons.append("retroactive risk, still within the migration margin")
        elif f.quantum and f.severity != "LOW" and mosca.now + mosca.migration_years > DEPRECATED_AFTER:
            score += 8
            reasons.append(f"the migration would finish after the NIST {DEPRECATED_AFTER} deadline")
        if f.verdict == "confirmed":
            score += 8
            reasons.append("confirmed by the skeptic agent")
        elif f.verdict == "disputed":
            score -= 15
            reasons.append("disputed by the skeptic agent")
        if len(f.agents) > 1:
            score += 3
            reasons.append(f"detected by {len(f.agents)} agents")
        if f.in_test:
            score *= 0.4
            reasons.append("it is in test or example code")
        f.score = round(max(0.0, min(score, 100.0)), 1)
        f.priority = _priority(f.score)
        # Equivalent to the CISA KEV rule: no model verdict can lower this.
        if not f.in_test and f.source == "rule" and ((f.hndl and mosca.violated) or f.rule in {"SEC-KEY", "SEC-TOKEN"}):
            f.priority = "P1"
        text = "; ".join(reasons)
        f.rationale = text[0].upper() + text[1:] + "."
    return sorted(findings, key=lambda f: (PRIORITY_ORDER[f.priority], -f.score, f.file, f.line))


def readiness(assets: list[CodeFinding]) -> tuple[int, int]:
    """(resistant asymmetric uses, total asymmetric uses) outside tests."""
    asym = [f for f in assets if f.crypto and not f.in_test and
            ALGORITHMS[f.crypto.algorithm].primitive in {"pke", "signature", "key-agree", "kem", "combiner", "other"}]
    return sum(ALGORITHMS[f.crypto.algorithm].status == "resistant" for f in asym), len(asym)


# --- Recipes by language ---
# The minimum versions are the ones that ship the algorithms in the standard or reference library.

RECIPES: dict[tuple[str, str], str] = {
    ("python", "kex"): "`cryptography>=48`: copy the kit with `centinel pqc-kit` and use `encrypt`/`decrypt` "
                       "(HPKE with ML-KEM-768 + X25519). The `legacy` parameter lets you read the old data during the transition.",
    ("python", "sig"): "`cryptography>=48`: the kit's `SigningKey` signs with Ed25519 + ML-DSA-65.",
    ("go", "kex"): "Go ≥ 1.26: `hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), info, msg)` with `hpke.MLKEM768X25519()`. "
                   "For TLS, Go ≥ 1.24 without setting `CurvePreferences` is enough.",
    ("go", "sig"): "Go ≥ 1.27: `crypto/mldsa` with `mldsa.MLDSA65()`.",
    ("java", "kex"): "JDK ≥ 24: `KeyPairGenerator.getInstance(\"ML-KEM-768\")` and `KEM.getInstance(\"ML-KEM\")`, combining the "
                     "secret with the X25519 one through a KDF. On earlier JDKs, Bouncy Castle.",
    ("java", "sig"): "JDK ≥ 24: `Signature.getInstance(\"ML-DSA\")` with `ML-DSA-65` keys.",
    ("javascript", "kex"): "Node ≥ 24.7 (OpenSSL 3.5): `crypto.encapsulate()`/`decapsulate()` with `ml-kem-768` keys, "
                           "combining the secret with the X25519 one through HKDF. In the browser, `@noble/post-quantum`.",
    ("javascript", "sig"): "Node ≥ 24.7: `crypto.sign()`/`verify()` with `ml-dsa-65` keys.",
    ("csharp", "kex"): ".NET ≥ 10: `System.Security.Cryptography.MLKem`.",
    ("csharp", "sig"): ".NET ≥ 10: `System.Security.Cryptography.MLDsa`.",
    ("rust", "kex"): "`aws-lc-rs` (ML-KEM) or `rustls` with the X25519MLKEM768 group.",
    ("rust", "sig"): "`aws-lc-rs` or RustCrypto's `ml-dsa` crate.",
    ("c", "kex"): "OpenSSL ≥ 3.5: `EVP_PKEY_encapsulate` with `ML-KEM-768`, or the X25519MLKEM768 TLS group.",
    ("c", "sig"): "OpenSSL ≥ 3.5: `EVP_PKEY_sign_message_*` with `ML-DSA-65`.",
    ("php", "kex"): "PHP does not expose ML-KEM in its API: delegate encryption to a service or KMS that supports it.",
    ("ruby", "kex"): "The openssl gem does not expose a stable ML-KEM API: delegate to a service or KMS that supports it.",
    ("conf", "kex"): "nginx/HAProxy with OpenSSL ≥ 3.5: TLS 1.3 and the X25519MLKEM768 group first. OpenSSH ≥ 9.9: mlkem768x25519-sha256.",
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
    """Work order: first what is already exploitable, then what is retroactive, then signatures."""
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
        Wave("Close what is exploitable today", "Classic P1 and P2 vulnerabilities. Post-quantum cryptography is "
             "useless if the key is in the repository or the certificate is not verified.",
             "immediately", "No classic P1 finding open and secrets rotated.", classic),
        Wave("Remove blockers", "Update libraries and language versions that do not support ML-KEM or ML-DSA, and "
             "decide what each ambiguous key is used for.", f"first quarter of {now + 1}",
             "All cryptographic dependencies support FIPS 203 and 204.", blockers + unknown),
        Wave("Hybrid channels", "TLS and SSH with X25519 + ML-KEM-768 key exchange. It is the change with the best ratio of "
             "protection to effort: it is negotiated, so old clients keep working.", f"{now + 1}",
             "Connections negotiate X25519MLKEM768 (check with `openssl s_client` ≥ 3.5).", channel,
             recipes(channel, "kex")),
        Wave("Long-lived data and keys", "Replace RSA, DH and ECDH in your own encryption with a hybrid KEM, and "
             "re-encrypt stored data that is still sensitive.", f"{min(now + mosca.migration_years, DEPRECATED_AFTER)}",
             "Nothing is written in the classical format any more and sensitive historical data has been re-encrypted.", kex,
             recipes(kex, "kex")),
        Wave("Signatures and certificates", "Move to ML-DSA, hybrid during the transition. Start with firmware, updates "
             "and roots of trust, which must remain valid for more years.", f"{DEPRECATED_AFTER}",
             "Every new long-lived signature includes ML-DSA or SLH-DSA.", sig, recipes(sig, "sig")),
    ]
    waves = [w for w in waves if w.findings]
    if any(w.name != "Close what is exploitable today" for w in waves):
        waves.append(Wave("Retire the classical", "Remove the compatibility paths and the vulnerable algorithms.",
                          f"before the end of {DISALLOWED_AFTER}", "The cryptographic inventory contains no algorithms vulnerable to Shor.", []))
    return waves
