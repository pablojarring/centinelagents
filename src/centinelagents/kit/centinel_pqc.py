"""Cifrado y firma híbridos poscuánticos, listos para copiar a tu proyecto.

Requiere `cryptography>=48`. No implementa criptografía propia: combina primitivas estandarizadas.

- Cifrado: HPKE (RFC 9180) con KEM híbrido ML-KEM-768 + X25519 y AES-256-GCM. Hay que romper los dos
  algoritmos para leer un mensaje, así que nunca es más débil que la criptografía clásica actual.
- Firma: Ed25519 y ML-DSA-65 a la vez. Solo es válida si lo son las dos.
- Agilidad: cada mensaje indica su suite y la clave que lo cifró, para poder rotar claves y cambiar de
  algoritmo sin romper los datos antiguos.

Uso:

    privada = ClaveCifrado.generar()
    cifrado = cifrar(b"dato", privada.publica(), contexto=b"clientes/v1")
    claro = descifrar(cifrado, [privada], contexto=b"clientes/v1")

Migrar datos existentes sin interrupciones: pasa en `legado` la función que descifra el formato anterior.
Los datos nuevos se escriben en formato híbrido, los antiguos se siguen leyendo, y `es_hibrido` permite
volver a cifrarlos poco a poco. Cuando no quede ninguno, elimina `legado`.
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

SUITE_768 = 1  # ML-KEM-768 + X25519: recomendada
SUITE_1024 = 2  # ML-KEM-1024 + P-384: nivel de seguridad 5
_SUITES = {
    SUITE_768: Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM),
    SUITE_1024: Suite(KEM.MLKEM1024_P384, KDF.HKDF_SHA384, AEAD.AES_256_GCM),
}
_MSG, _PRIV, _PUB = b"CPQ1", b"CPQs", b"CPQp"
_SIG, _SIGPRIV, _SIGPUB = b"CPF1", b"CPFs", b"CPFp"
_KID = 8
_ED_SIG = 64


class ErrorPQC(ValueError):
    """Datos con un formato inválido, de una clave desconocida o manipulados."""


def _cabecera(datos: bytes, magia: bytes, minimo: int) -> bytes:
    if not isinstance(datos, (bytes, bytearray)) or datos[:4] != magia or len(datos) < minimo:
        raise ErrorPQC("Formato no reconocido.")
    return bytes(datos[4:])


def _kid(publica: bytes) -> bytes:
    return hashlib.sha256(publica).digest()[:_KID]


# --- Cifrado ---


@dataclass(frozen=True)
class ClavePublicaCifrado:
    suite: int
    kem: object
    clasica: object

    def exportar(self) -> bytes:
        if self.suite == SUITE_768:
            clasica = self.clasica.public_bytes_raw()
        else:
            clasica = self.clasica.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return _PUB + bytes([self.suite]) + self.kem.public_bytes_raw() + clasica

    @classmethod
    def importar(cls, datos: bytes) -> ClavePublicaCifrado:
        cuerpo = _cabecera(datos, _PUB, 6)
        try:
            if cuerpo[0] == SUITE_768:
                return cls(SUITE_768, mlkem.MLKEM768PublicKey.from_public_bytes(cuerpo[1:1185]),
                           x25519.X25519PublicKey.from_public_bytes(cuerpo[1185:]))
            if cuerpo[0] == SUITE_1024:
                return cls(SUITE_1024, mlkem.MLKEM1024PublicKey.from_public_bytes(cuerpo[1:1569]),
                           ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), cuerpo[1569:]))
        except ValueError as exc:
            raise ErrorPQC("Clave pública dañada.") from exc
        raise ErrorPQC(f"Suite {cuerpo[0]} no soportada.")

    def _hpke(self):
        cls = MLKEM768X25519PublicKey if self.suite == SUITE_768 else MLKEM1024P384PublicKey
        return cls(self.kem, self.clasica)


@dataclass(frozen=True)
class ClaveCifrado:
    """Clave privada híbrida. `exportar()` devuelve un secreto: guárdalo en un gestor de secretos o KMS."""

    suite: int
    kem: object
    clasica: object

    @classmethod
    def generar(cls, suite: int = SUITE_768) -> ClaveCifrado:
        if suite == SUITE_768:
            return cls(suite, mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate())
        if suite == SUITE_1024:
            return cls(suite, mlkem.MLKEM1024PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1()))
        raise ErrorPQC(f"Suite {suite} no soportada.")

    def publica(self) -> ClavePublicaCifrado:
        return ClavePublicaCifrado(self.suite, self.kem.public_key(), self.clasica.public_key())

    def exportar(self) -> bytes:
        if self.suite == SUITE_768:
            clasica = self.clasica.private_bytes_raw()
        else:
            clasica = self.clasica.private_numbers().private_value.to_bytes(48, "big")
        return _PRIV + bytes([self.suite]) + self.kem.private_bytes_raw() + clasica

    @classmethod
    def importar(cls, datos: bytes) -> ClaveCifrado:
        cuerpo = _cabecera(datos, _PRIV, 6)
        suite, semilla, clasica = cuerpo[0], cuerpo[1:65], cuerpo[65:]
        try:
            if suite == SUITE_768:
                return cls(suite, mlkem.MLKEM768PrivateKey.from_seed_bytes(semilla),
                           x25519.X25519PrivateKey.from_private_bytes(clasica))
            if suite == SUITE_1024 and len(clasica) == 48:
                return cls(suite, mlkem.MLKEM1024PrivateKey.from_seed_bytes(semilla),
                           ec.derive_private_key(int.from_bytes(clasica, "big"), ec.SECP384R1()))
        except ValueError as exc:
            raise ErrorPQC("Clave privada dañada.") from exc
        raise ErrorPQC(f"Suite {suite} no soportada o clave dañada.")

    def _hpke(self):
        cls = MLKEM768X25519PrivateKey if self.suite == SUITE_768 else MLKEM1024P384PrivateKey
        return cls(self.kem, self.clasica)


def _info(cabecera: bytes, contexto: bytes) -> bytes:
    # La cabecera queda autenticada: cambiar la suite o el identificador de clave invalida el mensaje.
    return b"centinel-pqc/cifrado/v1|" + cabecera + b"|" + contexto


def cifrar(claro: bytes, publica: ClavePublicaCifrado, contexto: bytes = b"") -> bytes:
    """Cifra para el dueño de `publica`. `contexto` no se guarda: hay que pasar el mismo valor al descifrar."""
    cabecera = _MSG + bytes([publica.suite]) + _kid(publica.exportar())
    return cabecera + _SUITES[publica.suite].encrypt(claro, publica._hpke(), info=_info(cabecera, contexto))


def es_hibrido(datos: bytes) -> bool:
    """Indica si los datos ya usan el formato híbrido (para saber qué falta migrar)."""
    return datos[:4] == _MSG


def descifrar(datos: bytes, claves: Iterable[ClaveCifrado], contexto: bytes = b"",
              legado: Callable[[bytes], bytes] | None = None) -> bytes:
    """Descifra con la clave que corresponda. `legado` solo se usa si los datos no tienen formato híbrido."""
    if legado is not None and not es_hibrido(datos):
        return legado(datos)
    _cabecera(datos, _MSG, 5 + _KID)
    cabecera, cuerpo = bytes(datos[: 5 + _KID]), bytes(datos[5 + _KID:])
    for clave in claves:
        if clave.suite == cabecera[4] and _kid(clave.publica().exportar()) == cabecera[5:]:
            try:
                return _SUITES[clave.suite].decrypt(cuerpo, clave._hpke(), info=_info(cabecera, contexto))
            except Exception as exc:  # InvalidTag o longitud incorrecta: el motivo exacto no se revela
                raise ErrorPQC("No se pudo descifrar: datos o contexto incorrectos.") from exc
    raise ErrorPQC("Ninguna de las claves corresponde a este mensaje.")


# --- Firma ---


def _mensaje(datos: bytes, contexto: bytes) -> bytes:
    return b"centinel-pqc/firma/v1|" + len(contexto).to_bytes(4, "big") + contexto + datos


@dataclass(frozen=True)
class ClavePublicaFirma:
    ed: ed25519.Ed25519PublicKey
    ml: mldsa.MLDSA65PublicKey

    def exportar(self) -> bytes:
        return _SIGPUB + self.ed.public_bytes_raw() + self.ml.public_bytes_raw()

    @classmethod
    def importar(cls, datos: bytes) -> ClavePublicaFirma:
        cuerpo = _cabecera(datos, _SIGPUB, 37)
        try:
            return cls(ed25519.Ed25519PublicKey.from_public_bytes(cuerpo[:32]), mldsa.MLDSA65PublicKey.from_public_bytes(cuerpo[32:]))
        except ValueError as exc:
            raise ErrorPQC("Clave pública de firma dañada.") from exc

    def verificar(self, firma: bytes, datos: bytes, contexto: bytes = b"") -> bool:
        """True solo si la firma clásica y la poscuántica son válidas."""
        if firma[:4] != _SIG:
            return False
        mensaje = _mensaje(datos, contexto)
        try:
            self.ed.verify(firma[4: 4 + _ED_SIG], mensaje)
            self.ml.verify(firma[4 + _ED_SIG:], mensaje)
        except (InvalidSignature, ValueError):
            return False
        return True


@dataclass(frozen=True)
class ClaveFirma:
    ed: ed25519.Ed25519PrivateKey
    ml: mldsa.MLDSA65PrivateKey

    @classmethod
    def generar(cls) -> ClaveFirma:
        return cls(ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    def publica(self) -> ClavePublicaFirma:
        return ClavePublicaFirma(self.ed.public_key(), self.ml.public_key())

    def exportar(self) -> bytes:
        return _SIGPRIV + self.ed.private_bytes_raw() + self.ml.private_bytes_raw()

    @classmethod
    def importar(cls, datos: bytes) -> ClaveFirma:
        cuerpo = _cabecera(datos, _SIGPRIV, 68)
        try:
            return cls(ed25519.Ed25519PrivateKey.from_private_bytes(cuerpo[:32]), mldsa.MLDSA65PrivateKey.from_seed_bytes(cuerpo[32:]))
        except ValueError as exc:
            raise ErrorPQC("Clave privada de firma dañada.") from exc

    def firmar(self, datos: bytes, contexto: bytes = b"") -> bytes:
        mensaje = _mensaje(datos, contexto)
        return _SIG + self.ed.sign(mensaje) + self.ml.sign(mensaje)


def autoprueba() -> None:
    """Comprueba que tu instalación de `cryptography` soporta todo lo necesario."""
    for suite in _SUITES:
        clave = ClaveCifrado.importar(ClaveCifrado.generar(suite).exportar())
        publica = ClavePublicaCifrado.importar(clave.publica().exportar())
        if descifrar(cifrar(b"hola", publica, b"ctx"), [clave], b"ctx") != b"hola":
            raise ErrorPQC(f"La suite {suite} no recupera el mensaje.")
    firma = ClaveFirma.importar(ClaveFirma.generar().exportar())
    if not firma.publica().verificar(firma.firmar(b"hola"), b"hola") or firma.publica().verificar(firma.firmar(b"hola"), b"otro"):
        raise ErrorPQC("La firma híbrida no funciona.")


if __name__ == "__main__":
    autoprueba()
    print("OK: cifrado híbrido ML-KEM + X25519/P-384 y firma Ed25519 + ML-DSA-65 disponibles.")
