"""Catálogo criptográfico: qué le pasa a cada algoritmo frente a un ordenador cuántico y con qué se reemplaza.

- `shor`: clave pública basada en factorización o logaritmo discreto. El algoritmo de Shor la rompe del todo.
- `clasico`: ya es débil hoy, sin necesidad de un ordenador cuántico.
- `resistente`: sin ataque cuántico práctico conocido (incluye AES y SHA-2: Grover solo reduce el margen).

Plazos de NIST IR 8547 (final, octubre de 2026): los algoritmos de clave pública vulnerables quedan
obsoletos después de 2030 y prohibidos después de 2035, sin importar el tamaño de la clave.
"""

from __future__ import annotations

from dataclasses import dataclass

DEPRECATED_AFTER = 2030
DISALLOWED_AFTER = 2035


@dataclass(frozen=True)
class Algo:
    status: str  # shor | clasico | resistente
    primitive: str  # vocabulario de CycloneDX 1.6
    level: int = 0  # nivel de seguridad cuántica de NIST (0 = ninguno)
    functions: tuple[str, ...] = ()


_SIG = ("sign", "verify")
_KEM = ("encapsulate", "decapsulate")
_ENC = ("encrypt", "decrypt")

ALGORITHMS: dict[str, Algo] = {
    "RSA": Algo("shor", "pke"),
    "RSA-OAEP": Algo("shor", "pke", 0, _ENC),
    "RSA-PKCS1v15": Algo("shor", "pke", 0, _ENC),
    "RSA-Firma": Algo("shor", "signature", 0, _SIG),
    "EC": Algo("shor", "other"),
    "ECDSA": Algo("shor", "signature", 0, _SIG),
    "ECDH": Algo("shor", "key-agree", 0, ("keyderive",)),
    "X25519": Algo("shor", "key-agree", 0, ("keyderive",)),
    "X448": Algo("shor", "key-agree", 0, ("keyderive",)),
    "DH": Algo("shor", "key-agree", 0, ("keyderive",)),
    "ElGamal": Algo("shor", "pke", 0, _ENC),
    "DSA": Algo("shor", "signature", 0, _SIG),
    "Ed25519": Algo("shor", "signature", 0, _SIG),
    "Ed448": Algo("shor", "signature", 0, _SIG),
    "MD4": Algo("clasico", "hash", 0, ("digest",)),
    "MD5": Algo("clasico", "hash", 0, ("digest",)),
    "SHA-1": Algo("clasico", "hash", 0, ("digest",)),
    "DES": Algo("clasico", "block-cipher", 0, _ENC),
    "3DES": Algo("clasico", "block-cipher", 0, _ENC),
    "RC2": Algo("clasico", "block-cipher", 0, _ENC),
    "RC4": Algo("clasico", "stream-cipher", 0, _ENC),
    "Blowfish": Algo("clasico", "block-cipher", 0, _ENC),
    "AES-ECB": Algo("clasico", "block-cipher", 0, _ENC),
    "AES": Algo("resistente", "block-cipher", 1, _ENC),
    "AES-128": Algo("resistente", "block-cipher", 1, _ENC),
    "AES-192": Algo("resistente", "block-cipher", 3, _ENC),
    "AES-256": Algo("resistente", "block-cipher", 5, _ENC),
    "ChaCha20-Poly1305": Algo("resistente", "ae", 5, _ENC),
    "SHA-256": Algo("resistente", "hash", 2, ("digest",)),
    "SHA-384": Algo("resistente", "hash", 4, ("digest",)),
    "SHA-512": Algo("resistente", "hash", 5, ("digest",)),
    "ML-KEM": Algo("resistente", "kem", 3, _KEM),
    "ML-KEM-512": Algo("resistente", "kem", 1, _KEM),
    "ML-KEM-768": Algo("resistente", "kem", 3, _KEM),
    "ML-KEM-1024": Algo("resistente", "kem", 5, _KEM),
    "X25519MLKEM768": Algo("resistente", "combiner", 3, _KEM),
    "ML-DSA": Algo("resistente", "signature", 3, _SIG),
    "ML-DSA-44": Algo("resistente", "signature", 2, _SIG),
    "ML-DSA-65": Algo("resistente", "signature", 3, _SIG),
    "ML-DSA-87": Algo("resistente", "signature", 5, _SIG),
    "SLH-DSA": Algo("resistente", "signature", 1, _SIG),
}

_ALIASES = {
    "RSAENCRYPTION": "RSA", "OAEP": "RSA-OAEP", "RSAES-PKCS1-V1_5": "RSA-PKCS1v15",
    "RSA-PSS": "RSA-Firma", "RSASSA-PSS": "RSA-Firma", "RSASSA-PKCS1-V1_5": "RSA-Firma",
    "ECC": "EC", "ECIES": "ECDH", "ECDHE": "ECDH", "CURVE25519": "X25519", "XDH": "X25519",
    "EDDSA": "Ed25519", "DIFFIEHELLMAN": "DH", "DIFFIE-HELLMAN": "DH", "SHA1": "SHA-1",
    "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "DESEDE": "3DES", "TRIPLEDES": "3DES",
    "ARC4": "RC4", "ARCFOUR": "RC4", "MLKEM": "ML-KEM", "KYBER": "ML-KEM", "MLDSA": "ML-DSA", "DILITHIUM": "ML-DSA",
}
_CANON = {k.upper(): k for k in ALGORITHMS}


def canonical(name: str) -> str | None:
    """Normaliza el nombre de un algoritmo; None si no está en el catálogo."""
    key = name.strip().upper().replace(" ", "")
    return _CANON.get(key) or _ALIASES.get(key)


# Con qué se reemplaza cada uso. Híbrido siempre que se pueda: protege incluso si uno de los dos algoritmos falla.
REPLACEMENT = {
    "confidencialidad": (
        "Establecer claves con un KEM híbrido: X25519MLKEM768 en TLS 1.3, o HPKE con ML-KEM-768 + X25519 "
        "(FIPS 203) para datos en reposo, y cifrar con AES-256-GCM."
    ),
    "autenticidad": (
        "Firmar con ML-DSA-65 (FIPS 204), en modo híbrido con Ed25519/ECDSA durante la transición; "
        "SLH-DSA (FIPS 205) para firmware y raíces de confianza de larga vida."
    ),
    "indeterminado": (
        "Determinar primero para qué se usa la clave: si cifra o acuerda claves, migrar a ML-KEM híbrido con "
        "prioridad; si firma, a ML-DSA."
    ),
}
