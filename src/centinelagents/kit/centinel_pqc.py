"""Post-quantum hybrid encryption and signatures, ready to copy into your project.

Requires `cryptography>=48`. It implements no cryptography of its own: it combines standardized primitives.

- Encryption: HPKE (RFC 9180) with the hybrid KEM ML-KEM-768 + X25519 and AES-256-GCM. Both algorithms have to
  be broken to read a message, so it is never weaker than today's classical cryptography.
- Signatures: Ed25519 and ML-DSA-65 at the same time. A signature is valid only if both halves are.
- Agility: each message states its suite and the key that encrypted it, so you can rotate keys and change
  algorithms without breaking old data.

Usage:

    private = EncryptionKey.generate()
    blob = encrypt(b"data", private.public(), context=b"customers/v1")
    plaintext = decrypt(blob, [private], context=b"customers/v1")

To migrate existing data without interruptions, pass the function that decrypts the previous format as `legacy`.
New data is written in the hybrid format, old data can still be read, and `is_hybrid` lets you re-encrypt it
little by little. Once none is left, remove `legacy`.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.hpke import (
    AEAD, KDF, KEM, MLKEM768X25519PrivateKey, MLKEM768X25519PublicKey, MLKEM1024P384PrivateKey, MLKEM1024P384PublicKey, Suite,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SUITE_768 = 1  # ML-KEM-768 + X25519: recommended
SUITE_1024 = 2  # ML-KEM-1024 + P-384: security level 5
_SUITES = {
    SUITE_768: Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM),
    SUITE_1024: Suite(KEM.MLKEM1024_P384, KDF.HKDF_SHA384, AEAD.AES_256_GCM),
}
_MSG, _PRIV, _PUB = b"CPQ1", b"CPQs", b"CPQp"
_SIG, _SIGPRIV, _SIGPUB = b"CPS1", b"CPSs", b"CPSp"
_KID = 8
_ED_SIG = 64


class PQCError(ValueError):
    """Data with an invalid format, from an unknown key, or tampered with."""


def _body(data: bytes, magic: bytes, minimum: int) -> bytes:
    if not isinstance(data, (bytes, bytearray)) or data[:4] != magic or len(data) < minimum:
        raise PQCError("Unrecognized format.")
    return bytes(data[4:])


def _kid(public: bytes) -> bytes:
    return hashlib.sha256(public).digest()[:_KID]


# --- Encryption ---


@dataclass(frozen=True)
class PublicEncryptionKey:
    suite: int
    kem: object
    classical: object

    def export(self) -> bytes:
        if self.suite == SUITE_768:
            classical = self.classical.public_bytes_raw()
        else:
            classical = self.classical.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return _PUB + bytes([self.suite]) + self.kem.public_bytes_raw() + classical

    @classmethod
    def load(cls, data: bytes) -> PublicEncryptionKey:
        body = _body(data, _PUB, 6)
        try:
            if body[0] == SUITE_768:
                return cls(SUITE_768, mlkem.MLKEM768PublicKey.from_public_bytes(body[1:1185]),
                           x25519.X25519PublicKey.from_public_bytes(body[1185:]))
            if body[0] == SUITE_1024:
                return cls(SUITE_1024, mlkem.MLKEM1024PublicKey.from_public_bytes(body[1:1569]),
                           ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), body[1569:]))
        except ValueError as exc:
            raise PQCError("Damaged public key.") from exc
        raise PQCError(f"Suite {body[0]} is not supported.")

    def _hpke(self):
        cls = MLKEM768X25519PublicKey if self.suite == SUITE_768 else MLKEM1024P384PublicKey
        return cls(self.kem, self.classical)


@dataclass(frozen=True)
class EncryptionKey:
    """Hybrid private key. `export()` returns a secret: store it in a secrets manager or KMS."""

    suite: int
    kem: object
    classical: object

    @classmethod
    def generate(cls, suite: int = SUITE_768) -> EncryptionKey:
        if suite == SUITE_768:
            return cls(suite, mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate())
        if suite == SUITE_1024:
            return cls(suite, mlkem.MLKEM1024PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1()))
        raise PQCError(f"Suite {suite} is not supported.")

    def public(self) -> PublicEncryptionKey:
        return PublicEncryptionKey(self.suite, self.kem.public_key(), self.classical.public_key())

    def export(self) -> bytes:
        if self.suite == SUITE_768:
            classical = self.classical.private_bytes_raw()
        else:
            classical = self.classical.private_numbers().private_value.to_bytes(48, "big")
        return _PRIV + bytes([self.suite]) + self.kem.private_bytes_raw() + classical

    @classmethod
    def load(cls, data: bytes) -> EncryptionKey:
        body = _body(data, _PRIV, 6)
        suite, seed, classical = body[0], body[1:65], body[65:]
        try:
            if suite == SUITE_768:
                return cls(suite, mlkem.MLKEM768PrivateKey.from_seed_bytes(seed),
                           x25519.X25519PrivateKey.from_private_bytes(classical))
            if suite == SUITE_1024 and len(classical) == 48:
                return cls(suite, mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed),
                           ec.derive_private_key(int.from_bytes(classical, "big"), ec.SECP384R1()))
        except ValueError as exc:
            raise PQCError("Damaged private key.") from exc
        raise PQCError(f"Suite {suite} is not supported or the key is damaged.")

    def _hpke(self):
        cls = MLKEM768X25519PrivateKey if self.suite == SUITE_768 else MLKEM1024P384PrivateKey
        return cls(self.kem, self.classical)


def _info(header: bytes, context: bytes) -> bytes:
    # The header is authenticated: changing the suite or the key identifier invalidates the message.
    return b"centinel-pqc/encryption/v1|" + header + b"|" + context


def encrypt(plaintext: bytes, public: PublicEncryptionKey, context: bytes = b"") -> bytes:
    """Encrypts for the owner of `public`. `context` is not stored: pass the same value when decrypting."""
    header = _MSG + bytes([public.suite]) + _kid(public.export())
    return header + _SUITES[public.suite].encrypt(plaintext, public._hpke(), info=_info(header, context))


def is_hybrid(data: bytes) -> bool:
    """Tells whether the data already uses the hybrid format (to know what is left to migrate)."""
    return data[:4] == _MSG


def decrypt(data: bytes, keys: Iterable[EncryptionKey], context: bytes = b"",
            legacy: Callable[[bytes], bytes] | None = None) -> bytes:
    """Decrypts with the matching key. `legacy` is only used if the data is not in the hybrid format."""
    if legacy is not None and not is_hybrid(data):
        return legacy(data)
    _body(data, _MSG, 5 + _KID)
    header, body = bytes(data[: 5 + _KID]), bytes(data[5 + _KID:])
    for key in keys:
        if key.suite == header[4] and _kid(key.public().export()) == header[5:]:
            try:
                return _SUITES[key.suite].decrypt(body, key._hpke(), info=_info(header, context))
            except Exception as exc:  # InvalidTag or wrong length: the exact reason is not revealed
                raise PQCError("Could not decrypt: wrong data or context.") from exc
    raise PQCError("None of the keys matches this message.")


# --- Signatures ---


def _message(data: bytes, context: bytes) -> bytes:
    return b"centinel-pqc/signature/v1|" + len(context).to_bytes(4, "big") + context + data


@dataclass(frozen=True)
class VerifyingKey:
    ed: ed25519.Ed25519PublicKey
    ml: mldsa.MLDSA65PublicKey

    def export(self) -> bytes:
        return _SIGPUB + self.ed.public_bytes_raw() + self.ml.public_bytes_raw()

    @classmethod
    def load(cls, data: bytes) -> VerifyingKey:
        body = _body(data, _SIGPUB, 37)
        try:
            return cls(ed25519.Ed25519PublicKey.from_public_bytes(body[:32]), mldsa.MLDSA65PublicKey.from_public_bytes(body[32:]))
        except ValueError as exc:
            raise PQCError("Damaged public signing key.") from exc

    def verify(self, signature: bytes, data: bytes, context: bytes = b"") -> bool:
        """True only if both the classical and the post-quantum signatures are valid."""
        if signature[:4] != _SIG:
            return False
        message = _message(data, context)
        try:
            self.ed.verify(signature[4: 4 + _ED_SIG], message)
            self.ml.verify(signature[4 + _ED_SIG:], message)
        except (InvalidSignature, ValueError):
            return False
        return True


@dataclass(frozen=True)
class SigningKey:
    """Hybrid private key. `export()` returns a secret: store it in a secrets manager or KMS."""

    ed: ed25519.Ed25519PrivateKey
    ml: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> SigningKey:
        return cls(ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    def public(self) -> VerifyingKey:
        return VerifyingKey(self.ed.public_key(), self.ml.public_key())

    def export(self) -> bytes:
        return _SIGPRIV + self.ed.private_bytes_raw() + self.ml.private_bytes_raw()

    @classmethod
    def load(cls, data: bytes) -> SigningKey:
        body = _body(data, _SIGPRIV, 68)
        try:
            return cls(ed25519.Ed25519PrivateKey.from_private_bytes(body[:32]), mldsa.MLDSA65PrivateKey.from_seed_bytes(body[32:]))
        except ValueError as exc:
            raise PQCError("Damaged private signing key.") from exc

    def sign(self, data: bytes, context: bytes = b"") -> bytes:
        message = _message(data, context)
        return _SIG + self.ed.sign(message) + self.ml.sign(message)


def self_test() -> None:
    """Checks that your `cryptography` installation supports everything needed."""
    for suite in _SUITES:
        key = EncryptionKey.load(EncryptionKey.generate(suite).export())
        public = PublicEncryptionKey.load(key.public().export())
        if decrypt(encrypt(b"hello", public, b"ctx"), [key], b"ctx") != b"hello":
            raise PQCError(f"Suite {suite} does not recover the message.")
    signer = SigningKey.load(SigningKey.generate().export())
    if not signer.public().verify(signer.sign(b"hello"), b"hello") or signer.public().verify(signer.sign(b"hello"), b"other"):
        raise PQCError("The hybrid signature does not work.")


if __name__ == "__main__":
    self_test()
    print("OK: hybrid ML-KEM + X25519/P-384 encryption and Ed25519 + ML-DSA-65 signatures available.")
