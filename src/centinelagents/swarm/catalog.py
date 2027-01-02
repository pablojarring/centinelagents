"""Cryptographic catalog: what a quantum computer does to each algorithm and what replaces it.

- `shor`: public key based on factoring or discrete logarithms. Shor's algorithm breaks it completely.
- `weak`: already weak today, no quantum computer needed.
- `resistant`: no known practical quantum attack (includes AES and SHA-2: Grover only reduces the margin).

NIST IR 8547 deadlines (final, October 2026): vulnerable public-key algorithms are deprecated
after 2030 and disallowed after 2035, regardless of key size.
"""

from __future__ import annotations

from dataclasses import dataclass

DEPRECATED_AFTER = 2030
DISALLOWED_AFTER = 2035


@dataclass(frozen=True)
class Algo:
    status: str  # shor | weak | resistant
    primitive: str  # CycloneDX 1.6 vocabulary
    level: int = 0  # NIST quantum security level (0 = none)
    functions: tuple[str, ...] = ()


_SIG = ("sign", "verify")
_KEM = ("encapsulate", "decapsulate")
_ENC = ("encrypt", "decrypt")

ALGORITHMS: dict[str, Algo] = {
    "RSA": Algo("shor", "pke"),
    "RSA-OAEP": Algo("shor", "pke", 0, _ENC),
    "RSA-PKCS1v15": Algo("shor", "pke", 0, _ENC),
    "RSA-Signature": Algo("shor", "signature", 0, _SIG),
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
    "MD4": Algo("weak", "hash", 0, ("digest",)),
    "MD5": Algo("weak", "hash", 0, ("digest",)),
    "SHA-1": Algo("weak", "hash", 0, ("digest",)),
    "DES": Algo("weak", "block-cipher", 0, _ENC),
    "3DES": Algo("weak", "block-cipher", 0, _ENC),
    "RC2": Algo("weak", "block-cipher", 0, _ENC),
    "RC4": Algo("weak", "stream-cipher", 0, _ENC),
    "Blowfish": Algo("weak", "block-cipher", 0, _ENC),
    "AES-ECB": Algo("weak", "block-cipher", 0, _ENC),
    "AES": Algo("resistant", "block-cipher", 1, _ENC),
    "AES-128": Algo("resistant", "block-cipher", 1, _ENC),
    "AES-192": Algo("resistant", "block-cipher", 3, _ENC),
    "AES-256": Algo("resistant", "block-cipher", 5, _ENC),
    "ChaCha20-Poly1305": Algo("resistant", "ae", 5, _ENC),
    "SHA-256": Algo("resistant", "hash", 2, ("digest",)),
    "SHA-384": Algo("resistant", "hash", 4, ("digest",)),
    "SHA-512": Algo("resistant", "hash", 5, ("digest",)),
    "ML-KEM": Algo("resistant", "kem", 3, _KEM),
    "ML-KEM-512": Algo("resistant", "kem", 1, _KEM),
    "ML-KEM-768": Algo("resistant", "kem", 3, _KEM),
    "ML-KEM-1024": Algo("resistant", "kem", 5, _KEM),
    "X25519MLKEM768": Algo("resistant", "combiner", 3, _KEM),
    "ML-DSA": Algo("resistant", "signature", 3, _SIG),
    "ML-DSA-44": Algo("resistant", "signature", 2, _SIG),
    "ML-DSA-65": Algo("resistant", "signature", 3, _SIG),
    "ML-DSA-87": Algo("resistant", "signature", 5, _SIG),
    "SLH-DSA": Algo("resistant", "signature", 1, _SIG),
}

_ALIASES = {
    "RSAENCRYPTION": "RSA", "OAEP": "RSA-OAEP", "RSAES-PKCS1-V1_5": "RSA-PKCS1v15",
    "RSA-PSS": "RSA-Signature", "RSASSA-PSS": "RSA-Signature", "RSASSA-PKCS1-V1_5": "RSA-Signature",
    "ECC": "EC", "ECIES": "ECDH", "ECDHE": "ECDH", "CURVE25519": "X25519", "XDH": "X25519",
    "EDDSA": "Ed25519", "DIFFIEHELLMAN": "DH", "DIFFIE-HELLMAN": "DH", "SHA1": "SHA-1",
    "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "DESEDE": "3DES", "TRIPLEDES": "3DES",
    "ARC4": "RC4", "ARCFOUR": "RC4", "MLKEM": "ML-KEM", "KYBER": "ML-KEM", "MLDSA": "ML-DSA", "DILITHIUM": "ML-DSA",
}
_CANON = {k.upper(): k for k in ALGORITHMS}


def canonical(name: str) -> str | None:
    """Normalizes an algorithm name; None if it is not in the catalog."""
    key = name.strip().upper().replace(" ", "")
    return _CANON.get(key) or _ALIASES.get(key)


# What replaces each use. Hybrid whenever possible: it protects even if one of the two algorithms fails.
REPLACEMENT = {
    "confidentiality": (
        "Establish keys with a hybrid KEM: X25519MLKEM768 in TLS 1.3, or HPKE with ML-KEM-768 + X25519 "
        "(FIPS 203) for data at rest, and encrypt with AES-256-GCM."
    ),
    "authenticity": (
        "Sign with ML-DSA-65 (FIPS 204), in hybrid mode with Ed25519/ECDSA during the transition; "
        "SLH-DSA (FIPS 205) for firmware and long-lived roots of trust."
    ),
    "undetermined": (
        "First determine what the key is used for: if it encrypts or agrees on keys, migrate to hybrid ML-KEM as a "
        "priority; if it signs, to ML-DSA."
    ),
}
