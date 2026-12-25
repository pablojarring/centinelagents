"""Motor de reglas deterministas: la base verificable sobre la que razonan los agentes.

Python se analiza con su AST (`pyrules`). El resto de lenguajes usa expresiones regulares sobre el código
con los comentarios en blanco, de modo que un ejemplo comentado no cuenta como hallazgo.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from .catalog import ALGORITHMS, REPLACEMENT, canonical
from .models import CodeFinding, CryptoUse, Severity, SourceFile, Usage

AGENT_CRYPTO, AGENT_SECRETS, AGENT_INJECTION, AGENT_CONFIG = "criptografia", "secretos", "inyeccion", "configuracion"


@dataclass(frozen=True)
class RuleMeta:
    agent: str
    title: str
    cwe: str
    severity: Severity
    confidence: float
    explanation: str
    remediation: str


META: dict[str, RuleMeta] = {
    # --- Poscuántico ---
    "PQC-KEX": RuleMeta(
        AGENT_CRYPTO, "Cifrado o acuerdo de claves vulnerable a un ordenador cuántico", "CWE-327", "HIGH", 0.9,
        "Shor rompe RSA, Diffie-Hellman y las curvas elípticas. Quien capture hoy este tráfico o estos datos podrá "
        "descifrarlos cuando exista un ordenador cuántico suficiente (cosechar ahora, descifrar después).",
        REPLACEMENT["confidencialidad"]),
    "PQC-SIG": RuleMeta(
        AGENT_CRYPTO, "Firma digital vulnerable a un ordenador cuántico", "CWE-327", "MEDIUM", 0.9,
        "Un ordenador cuántico permitiría falsificar estas firmas. No hay riesgo retroactivo sobre lo ya verificado, "
        "pero sí para firmas que deban seguir siendo válidas muchos años (firmware, documentos, raíces de confianza).",
        REPLACEMENT["autenticidad"]),
    "PQC-KEY": RuleMeta(
        AGENT_CRYPTO, "Clave asimétrica clásica de uso no determinado", "CWE-327", "MEDIUM", 0.8,
        "Se genera o usa una clave vulnerable a Shor y en este archivo no se ve si cifra o firma.",
        REPLACEMENT["indeterminado"]),
    "PQC-TLS": RuleMeta(
        AGENT_CRYPTO, "Configuración TLS que impide el intercambio de claves poscuántico", "CWE-327", "HIGH", 0.85,
        "El intercambio híbrido X25519MLKEM768 solo existe en TLS 1.3 y debe estar entre los grupos permitidos. "
        "Esta configuración fija versiones o curvas clásicas, así que el tráfico capturado hoy será descifrable.",
        "Permitir TLS 1.3 y poner X25519MLKEM768 como primer grupo, con X25519 como alternativa. "
        "Requiere OpenSSL ≥ 3.5, Go ≥ 1.24 o equivalente."),
    "PQC-SSH": RuleMeta(
        AGENT_CRYPTO, "SSH limitado a intercambios de claves clásicos", "CWE-327", "HIGH", 0.9,
        "La lista KexAlgorithms excluye los intercambios híbridos poscuánticos que OpenSSH ya ofrece por defecto.",
        "Poner mlkem768x25519-sha256 al inicio de KexAlgorithms (OpenSSH ≥ 9.9) o eliminar la directiva en OpenSSH ≥ 10."),
    "PQC-CERT": RuleMeta(
        AGENT_CRYPTO, "Certificado con clave clásica en el repositorio", "CWE-327", "LOW", 0.95,
        "El certificado usa una clave pública vulnerable a Shor.",
        "Inventariarlo, automatizar su renovación y emitir certificados ML-DSA cuando tu autoridad de certificación los ofrezca."),
    "PQC-DEP": RuleMeta(
        AGENT_CRYPTO, "Versión que bloquea la migración poscuántica", "CWE-1104", "MEDIUM", 0.9,
        "La versión declarada no incluye los algoritmos poscuánticos estandarizados por NIST.",
        "Actualizar a una versión con soporte de ML-KEM y ML-DSA."),
    # --- Criptografía clásica ---
    "CRY-HASH": RuleMeta(
        AGENT_CRYPTO, "Función hash rota", "CWE-328", "MEDIUM", 0.65,
        "MD5 y SHA-1 tienen colisiones prácticas. Es grave si protege integridad, firmas o identidad; "
        "menos si solo es una clave de caché.",
        "Usar SHA-256 o superior. En Python, si no es para seguridad, declararlo con usedforsecurity=False."),
    "CRY-CIPHER": RuleMeta(
        AGENT_CRYPTO, "Cifrado simétrico obsoleto", "CWE-327", "HIGH", 0.9,
        "DES, 3DES, RC2, RC4 y Blowfish se rompen con recursos clásicos.",
        "Usar AES-256-GCM o ChaCha20-Poly1305 con nonce único por mensaje."),
    "CRY-ECB": RuleMeta(
        AGENT_CRYPTO, "Cifrado en modo ECB", "CWE-327", "HIGH", 0.9,
        "ECB cifra igual los bloques iguales: filtra patrones y no detecta manipulaciones.",
        "Usar AES-256-GCM con nonce único por mensaje."),
    "CRY-PWHASH": RuleMeta(
        AGENT_CRYPTO, "Contraseña protegida con un hash rápido", "CWE-916", "HIGH", 0.8,
        "Los hashes de propósito general permiten probar miles de millones de contraseñas por segundo.",
        "Usar Argon2id, scrypt o bcrypt con sal por usuario."),
    "CRY-RANDOM": RuleMeta(
        AGENT_CRYPTO, "Valor secreto generado con un generador predecible", "CWE-338", "HIGH", 0.8,
        "El generador es predecible a partir de unas pocas salidas; un atacante puede adivinar el token.",
        "Usar un generador criptográfico (secrets en Python, crypto.randomBytes en Node, SecureRandom en Java)."),
    "CRY-TLS-VERIFY": RuleMeta(
        AGENT_CONFIG, "Verificación de certificados TLS desactivada", "CWE-295", "HIGH", 0.9,
        "Cualquiera en la red puede suplantar al servidor y leer o alterar el tráfico. Ningún algoritmo, "
        "ni siquiera poscuántico, protege una conexión que no autentica al otro extremo.",
        "Activar la verificación y, si hay una autoridad interna, añadir su certificado al almacén de confianza."),
    "CRY-TLS-OLD": RuleMeta(
        AGENT_CONFIG, "Versión de TLS/SSL obsoleta permitida", "CWE-326", "HIGH", 0.9,
        "SSLv3, TLS 1.0 y TLS 1.1 están retirados y tienen ataques conocidos.",
        "Permitir solo TLS 1.2 y 1.3."),
    "CRY-JWT-VERIFY": RuleMeta(
        AGENT_CRYPTO, "JWT aceptado sin verificar su firma", "CWE-347", "HIGH", 0.85,
        "Un token sin verificar puede haber sido fabricado por cualquiera.",
        "Verificar siempre la firma con una lista explícita de algoritmos."),
    # --- Secretos ---
    "SEC-KEY": RuleMeta(
        AGENT_SECRETS, "Clave privada en el repositorio", "CWE-321", "CRITICAL", 0.95,
        "Quien tenga acceso al código (o a su historial) tiene la clave.",
        "Revocarla y rotarla, sacarla del repositorio y de su historial, y usar un gestor de secretos."),
    "SEC-TOKEN": RuleMeta(
        AGENT_SECRETS, "Credencial de un servicio en el código", "CWE-798", "CRITICAL", 0.95,
        "El formato coincide con una credencial real de un proveedor.",
        "Revocarla en el proveedor, rotarla y leerla de un gestor de secretos."),
    "SEC-PASSWORD": RuleMeta(
        AGENT_SECRETS, "Secreto escrito en el código", "CWE-798", "HIGH", 0.65,
        "Parece un secreto literal. Queda en el historial de git aunque se borre después.",
        "Rotarlo y leerlo de una variable de entorno o un gestor de secretos."),
    # --- Inyección ---
    "INJ-SQL": RuleMeta(
        AGENT_INJECTION, "Consulta SQL construida con texto dinámico", "CWE-89", "HIGH", 0.8,
        "Si alguno de los valores llega de fuera, permite leer o modificar la base de datos.",
        "Usar parámetros de la consulta en lugar de concatenar o interpolar."),
    "INJ-CMD": RuleMeta(
        AGENT_INJECTION, "Comando de sistema construido con texto dinámico", "CWE-78", "HIGH", 0.8,
        "Si alguno de los valores llega de fuera, permite ejecutar comandos arbitrarios.",
        "Pasar los argumentos como lista, sin shell."),
    "INJ-EVAL": RuleMeta(
        AGENT_INJECTION, "Evaluación dinámica de código", "CWE-95", "HIGH", 0.65,
        "Ejecutar texto como código permite tomar el control del proceso si ese texto es manipulable.",
        "Reemplazar por un parser de datos (ast.literal_eval, JSON) o una tabla de funciones permitidas."),
    "INJ-DESER": RuleMeta(
        AGENT_INJECTION, "Deserialización insegura", "CWE-502", "HIGH", 0.65,
        "Deserializar datos manipulables con este formato permite ejecutar código.",
        "Usar JSON u otro formato de solo datos; si es inevitable, verificar antes una firma o un MAC."),
    "INJ-YAML": RuleMeta(
        AGENT_INJECTION, "Carga de YAML insegura", "CWE-502", "HIGH", 0.85,
        "El cargador permite instanciar objetos arbitrarios desde el documento.",
        "Usar yaml.safe_load."),
    "INJ-HTML": RuleMeta(
        AGENT_INJECTION, "HTML o plantilla generados con texto dinámico", "CWE-79", "MEDIUM", 0.6,
        "Sin escapar, permite ejecutar scripts en el navegador o código en la plantilla.",
        "Usar plantillas con autoescape o textContent; sanear si se necesita HTML."),
    "INJ-PATH": RuleMeta(
        AGENT_INJECTION, "Extracción de archivos sin validar rutas", "CWE-22", "MEDIUM", 0.6,
        "Un archivo comprimido malicioso puede escribir fuera del destino.",
        'En tarfile, usar extractall(..., filter="data").'),
    # --- Configuración ---
    "CFG-DEBUG": RuleMeta(
        AGENT_CONFIG, "Modo de depuración activado", "CWE-489", "MEDIUM", 0.7,
        "Expone trazas internas y, en Flask, una consola que ejecuta código.",
        "Desactivarlo y controlarlo por variable de entorno."),
    "CFG-DOCKER-ROOT": RuleMeta(
        AGENT_CONFIG, "Contenedor que se ejecuta como root", "CWE-250", "LOW", 0.8,
        "Un fallo en la aplicación da privilegios de root dentro del contenedor.",
        "Crear un usuario sin privilegios y cambiar a él con USER."),
    "CFG-PIPE-SH": RuleMeta(
        AGENT_CONFIG, "Descarga ejecutada sin verificar", "CWE-494", "MEDIUM", 0.75,
        "Se ejecuta lo que devuelva el servidor en ese momento, sin comprobar su integridad.",
        "Fijar la versión y verificar un hash o una firma antes de ejecutar."),
    "CFG-GHA-INJ": RuleMeta(
        AGENT_CONFIG, "Inyección en un workflow de GitHub Actions", "CWE-94", "HIGH", 0.85,
        "Un título, rama o comentario controlado por un tercero se inserta en el script y se ejecuta.",
        "Pasar el valor por una variable de entorno (env:) y usarla entre comillas."),
    "INV-CRYPTO": RuleMeta(
        AGENT_CRYPTO, "Uso criptográfico inventariado", "", "INFO", 0.9, "Algoritmo sin debilidad conocida.", ""),
}


def make(rule: str, sf: SourceFile, line: int, *, crypto: CryptoUse | None = None, severity: Severity | None = None,
         note: str = "", snippet: str | None = None, confidence: float | None = None) -> CodeFinding:
    meta = META[rule]
    if snippet is None:
        lines = sf.text.split("\n")
        snippet = lines[line - 1].strip()[:240] if line <= len(lines) else ""
    return CodeFinding(
        rule=rule, agents=[meta.agent], title=meta.title, cwe=meta.cwe, severity=severity or meta.severity,
        confidence=confidence or meta.confidence, file=sf.path, line=line, snippet=snippet, lang=sf.lang,
        explanation=(meta.explanation + (" " + note if note else "")).strip(), remediation=meta.remediation,
        crypto=crypto, in_test=sf.in_test,
    )


def crypto_finding(sf: SourceFile, line: int, algorithm: str, usage: Usage = "indeterminado", *,
                   key_size: int | None = None, curve: str | None = None) -> CodeFinding:
    """Elige la regla según lo que el catálogo dice del algoritmo y del uso."""
    info = ALGORITHMS[algorithm]
    use = CryptoUse(algorithm=algorithm, usage=usage, key_size=key_size, curve=curve)
    if algorithm == "AES-ECB":
        return make("CRY-ECB", sf, line, crypto=use)
    if info.status == "resistente":
        return make("INV-CRYPTO", sf, line, crypto=use)
    if info.status == "clasico":
        return make("CRY-HASH" if info.primitive == "hash" else "CRY-CIPHER", sf, line, crypto=use)
    rule = {"confidencialidad": "PQC-KEX", "autenticidad": "PQC-SIG"}.get(usage, "PQC-KEY")
    if key_size and key_size < 2048 and algorithm.startswith(("RSA", "DSA", "DH")):
        return make(rule, sf, line, crypto=use, severity="CRITICAL",
                    note=f"Además, {key_size} bits es insuficiente incluso frente a ordenadores clásicos.")
    return make(rule, sf, line, crypto=use)


# --- Comentarios ---

_C_TOKENS = re.compile(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`|(?P<c>//[^\n]*|/\*.*?\*/)', re.S)
_HASH_TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|(?P<c>(?<![^\s;])#[^\n]*)')
_C_LANGS = {"javascript", "java", "go", "rust", "csharp", "c", "gomod"}
_HASH_LANGS = {"shell", "yaml", "conf", "docker", "requirements", "ruby"}


def blank_comments(text: str, lang: str) -> str:
    """Sustituye los comentarios por espacios sin mover líneas ni columnas."""
    def blank(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group(0)) if m.group("c") else m.group(0)

    if lang in _C_LANGS or lang == "php":
        text = _C_TOKENS.sub(blank, text)
    if lang in _HASH_LANGS or lang == "php":
        text = _HASH_TOKENS.sub(blank, text)
    return text


# --- Reglas criptográficas por lenguaje: (lenguajes, patrón, algoritmo, uso) ---
# Si el algoritmo es None se toma del grupo "a" y se normaliza con el catálogo.

C, A, U = "confidencialidad", "autenticidad", "indeterminado"
_JCA_SIG = r'Signature\s*\.\s*getInstance\(\s*"[^"]*'

CRYPTO_RULES: list[tuple[str, str, str | None, Usage]] = [
    # JavaScript / TypeScript
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]", "RSA", U),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa-pss['\"]", "RSA-Firma", A),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]", "EC", U),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]dsa['\"]", "DSA", A),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<a>ed25519|ed448)['\"]", None, A),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<a>x25519|x448|dh)['\"]", None, C),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<a>ml-(?:kem|dsa)-\d+)['\"]", None, U),
    ("javascript", r"\bcreateECDH\(", "ECDH", C),
    ("javascript", r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\(", "DH", C),
    ("javascript", r"\b(?:publicEncrypt|privateDecrypt)\(", "RSA-OAEP", C),
    ("javascript", r"\bcreate(?:Sign|Verify)\(\s*['\"]RSA", "RSA-Firma", A),
    ("javascript", r"\bname\s*:\s*['\"]RSA-OAEP['\"]", "RSA-OAEP", C),
    ("javascript", r"\bname\s*:\s*['\"](?P<a>RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519)['\"]", None, A),
    ("javascript", r"\bname\s*:\s*['\"](?P<a>ECDH|X25519)['\"]", None, C),
    ("javascript", r"\bpki\s*\.\s*rsa\s*\.\s*generateKeyPair\(", "RSA", U),
    ("javascript", r"\bnew\s+NodeRSA\(", "RSA", U),
    ("javascript", r"\bnew\s+(?:elliptic\.)?EC\(\s*['\"]", "EC", U),
    ("javascript", r"\bnacl\s*\.\s*box\b", "X25519", C),
    ("javascript", r"\bnacl\s*\.\s*sign\b", "Ed25519", A),
    ("javascript", r"\balgorithms?['\"]?\s*:\s*\[?\s*['\"](?:RS|PS)(?:256|384|512)['\"]", "RSA-Firma", A),
    ("javascript", r"\balgorithms?['\"]?\s*:\s*\[?\s*['\"]ES(?:256K?|384|512)['\"]", "ECDSA", A),
    ("javascript", r"\bsetProtectedHeader\(\s*\{[^}]*alg['\"]?\s*:\s*['\"](?:RS|PS)\d", "RSA-Firma", A),
    ("javascript", r"\bcreateHash\(\s*['\"](?P<a>md4|md5|sha1|sha256|sha384|sha512)['\"]", None, "integridad"),
    ("javascript", r"\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['\"]aes-\d+-ecb['\"]", "AES-ECB", C),
    ("javascript", r"\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['\"](?P<a>aes-(?:128|192|256))-(?!ecb)", None, C),
    ("javascript", r"\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['\"](?:des-ede|des3)", "3DES", C),
    ("javascript", r"\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['\"]des-(?!ede)", "DES", C),
    ("javascript", r"\bcreate(?:Cipher|Decipher)(?:iv)?\(\s*['\"](?P<a>rc4|rc2)", None, C),
    ("javascript", r"\bml_kem(?:512|768|1024)\s*\.\s*(?:keygen|encapsulate|decapsulate)", "ML-KEM", C),
    ("javascript", r"\bml_dsa(?:44|65|87)\s*\.\s*(?:keygen|sign|verify)", "ML-DSA", A),
    # Java / Kotlin / Scala
    ("java", r'Key(?:PairGenerator|Factory)\s*\.\s*getInstance\(\s*"(?P<a>RSA|EC|ElGamal)"', None, U),
    ("java", r'Key(?:PairGenerator|Factory)\s*\.\s*getInstance\(\s*"(?P<a>DSA|EdDSA|Ed25519|Ed448)"', None, A),
    ("java", r'Key(?:PairGenerator|Factory)\s*\.\s*getInstance\(\s*"(?P<a>DH|DiffieHellman|XDH|X25519|X448)"', None, C),
    ("java", r'Key(?:PairGenerator|Factory)\s*\.\s*getInstance\(\s*"(?P<a>ML-(?:KEM|DSA)(?:-\d+)?)"', None, U),
    ("java", r'\bKEM\s*\.\s*getInstance\(\s*"(?P<a>ML-KEM[^"]*)"', None, C),
    ("java", r'KeyAgreement\s*\.\s*getInstance\(\s*"(?P<a>ECDH|DH|DiffieHellman|XDH|X25519|X448)"', None, C),
    ("java", r'Cipher\s*\.\s*getInstance\(\s*"RSA(?:/[^"]*)?"', "RSA-OAEP", C),
    ("java", r'Cipher\s*\.\s*getInstance\(\s*"ECIES"', "ECDH", C),
    ("java", r'Cipher\s*\.\s*getInstance\(\s*"AES(?:/ECB[^"]*)?"', "AES-ECB", C),
    ("java", r'Cipher\s*\.\s*getInstance\(\s*"AES/(?!ECB)', "AES", C),
    ("java", r'Cipher\s*\.\s*getInstance\(\s*"(?P<a>DESede|DES|RC4|ARCFOUR|RC2|Blowfish)\b', None, C),
    ("java", _JCA_SIG + r"with(?:ECDSA)", "ECDSA", A),
    ("java", _JCA_SIG + r"withDSA", "DSA", A),
    ("java", _JCA_SIG + r"(?:withRSA|RSASSA-PSS)", "RSA-Firma", A),
    ("java", _JCA_SIG + r"Ed(?:DSA|25519|448)", "Ed25519", A),
    ("java", _JCA_SIG + r"ML-DSA", "ML-DSA", A),
    ("java", r'MessageDigest\s*\.\s*getInstance\(\s*"(?P<a>MD4|MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512)"', None, "integridad"),
    ("java", r"\bSignatureAlgorithm\s*\.\s*(?:RS|PS)\d{3}\b|\bAlgorithm\s*\.\s*RSA\d{3}\(", "RSA-Firma", A),
    ("java", r"\bSignatureAlgorithm\s*\.\s*ES\d{3}\b|\bAlgorithm\s*\.\s*ECDSA\d{3}\(", "ECDSA", A),
    # Go
    ("go", r"\brsa\.Generate(?:MultiPrime)?Key\(", "RSA", U),
    ("go", r"\brsa\.(?:En|De)crypt(?:OAEP|PKCS1v15)\w*\(", "RSA-OAEP", C),
    ("go", r"\brsa\.(?:Sign|Verify)\w+\(", "RSA-Firma", A),
    ("go", r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(", "ECDSA", A),
    ("go", r"\becdh\.P(?:256|384|521)\(\)", "ECDH", C),
    ("go", r"\becdh\.X25519\(\)|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(|\bbox\.(?:Seal|Open|GenerateKey)\w*\(", "X25519", C),
    ("go", r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\(", "Ed25519", A),
    ("go", r"\bmlkem\.(?:Generate|New(?:En|De)capsulation)Key(?P<a>768|1024)\(", "ML-KEM", C),
    ("go", r"\bhpke\.MLKEM\w+\(\)", "ML-KEM", C),
    ("go", r"\bmldsa\.(?:GenerateKey|MLDSA\d+)\(", "ML-DSA", A),
    ("go", r"\b(?P<a>md5|sha1|sha256|sha512)\.(?:New|Sum\w*)\(", None, "integridad"),
    ("go", r"\bdes\.NewCipher\(", "DES", C),
    ("go", r"\bdes\.NewTripleDESCipher\(", "3DES", C),
    ("go", r"\brc4\.NewCipher\(", "RC4", C),
    ("go", r"\baes\.NewCipher\(", "AES", C),
    ("go", r"\bjwt\.SigningMethod(?:RS|PS)\d{3}\b", "RSA-Firma", A),
    ("go", r"\bjwt\.SigningMethodES\d{3}\b", "ECDSA", A),
    # Rust
    ("rust", r"\bRsaPrivateKey::(?:new|from_\w+)\(|\bRsa::generate\w*\(", "RSA", U),
    ("rust", r"\b(?:Oaep|Pkcs1v15Encrypt)\b\s*(?:::|[,)])", "RSA-OAEP", C),
    ("rust", r"\b(?:EphemeralSecret|StaticSecret|ReusableSecret)::(?:random|new)\w*\(", "X25519", C),
    ("rust", r"\bagreement::(?:X25519|ECDH_P\d+)\b", "ECDH", C),
    ("rust", r"\bEd25519KeyPair::\w+\(|\bed25519_dalek::", "Ed25519", A),
    ("rust", r"\bEcdsaKeyPair::\w+\(|\b(?:p256|p384|k256)::ecdsa\b", "ECDSA", A),
    ("rust", r"\b[Mm]d5::(?:compute|new|digest)\(", "MD5", "integridad"),
    ("rust", r"\b[Ss]ha1::(?:new|digest)\(", "SHA-1", "integridad"),
    ("rust", r"\bMlKem(?P<a>512|768|1024)\b", "ML-KEM", C),
    # C#
    ("csharp", r"\bRSA\.Create\(|\bnew\s+RSA(?:CryptoServiceProvider|Cng)\(", "RSA", U),
    ("csharp", r"\bECDsa\.Create\(|\bnew\s+ECDsaCng\(", "ECDSA", A),
    ("csharp", r"\bECDiffieHellman\.Create\(|\bnew\s+ECDiffieHellmanCng\(", "ECDH", C),
    ("csharp", r"\bDSA\.Create\(", "DSA", A),
    ("csharp", r"\b(?P<a>MD5|SHA1|SHA256|SHA384|SHA512)\.(?:Create|HashData)\(", None, "integridad"),
    ("csharp", r"\bnew\s+(?P<a>MD5|SHA1|DES|TripleDES|RC2)CryptoServiceProvider\(", None, U),
    ("csharp", r"\b(?P<a>TripleDES|DES|RC2)\.Create\(", None, C),
    ("csharp", r"\bCipherMode\.ECB\b", "AES-ECB", C),
    ("csharp", r"\bMLKem\.\w+\(", "ML-KEM", C),
    ("csharp", r"\bMLDsa\.\w+\(", "ML-DSA", A),
    # PHP
    ("php", r"\bopenssl_pkey_new\(", "RSA", U),
    ("php", r"\bopenssl_(?:public_encrypt|private_decrypt|seal)\(", "RSA-OAEP", C),
    ("php", r"\bopenssl_(?:sign|verify)\(", "RSA-Firma", A),
    ("php", r"\bsodium_crypto_(?:box|kx)\w*\(", "X25519", C),
    ("php", r"\bsodium_crypto_sign\w*\(", "Ed25519", A),
    ("php", r"(?<![\w>:$])(?P<a>md5|sha1)\(", None, "integridad"),
    # Ruby
    ("ruby", r"\bOpenSSL::PKey::RSA\b", "RSA", U),
    ("ruby", r"\bOpenSSL::PKey::EC\b", "EC", U),
    ("ruby", r"\bOpenSSL::PKey::DH\b", "DH", C),
    ("ruby", r"\bDigest::(?P<a>MD5|SHA1|SHA256|SHA512)\b", None, "integridad"),
    # C / C++
    ("c", r"\bRSA_generate_key(?:_ex)?\s*\(|\bEVP_RSA_gen\s*\(|\bEVP_PKEY_CTX_set_rsa_keygen_bits\s*\(", "RSA", U),
    ("c", r"\bRSA_(?:public_encrypt|private_decrypt)\s*\(", "RSA-OAEP", C),
    ("c", r"\bRSA_(?:sign|verify)\s*\(", "RSA-Firma", A),
    ("c", r"\bECDSA_(?:do_)?(?:sign|verify)\w*\s*\(", "ECDSA", A),
    ("c", r"\bECDH_compute_key\s*\(", "ECDH", C),
    ("c", r"\bEC_KEY_generate_key\s*\(|\bEVP_EC_gen\s*\(", "EC", U),
    ("c", r"\bDH_(?:generate_key|compute_key)\s*\(", "DH", C),
    ("c", r"\bcrypto_(?:box|kx)_\w*(?:keypair|easy|seal|keys)\s*\(", "X25519", C),
    ("c", r"\b(?:EVP_md5|MD5_Init|MD5)\s*\(", "MD5", "integridad"),
    ("c", r"\b(?:EVP_sha1|SHA1_Init|SHA1)\s*\(", "SHA-1", "integridad"),
    ("c", r"\bEVP_des_ede3\w*\s*\(", "3DES", C),
    ("c", r"\bEVP_des_(?!ede)\w*\s*\(", "DES", C),
    ("c", r"\bEVP_rc4\s*\(", "RC4", C),
    ("c", r"\bEVP_aes_\d+_ecb\s*\(", "AES-ECB", C),
    ("c", r"\bOQS_KEM_new\s*\(", "ML-KEM", C),
]

# --- Resto de reglas: (regla, lenguajes, patrón) ---
_SQL_START = r"\s*(?i:select\s|insert\s+into|update\s|delete\s+from|drop\s|alter\s|create\s)"

PATTERN_RULES: list[tuple[str, str, str]] = [
    ("CRY-TLS-VERIFY", "javascript", r"\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0"),
    ("CRY-TLS-VERIFY", "go", r"\bInsecureSkipVerify\s*:\s*true\b"),
    ("CRY-TLS-VERIFY", "java", r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bNoopHostnameVerifier\b|\bTrustAllStrategy\b"),
    ("CRY-TLS-VERIFY", "rust", r"\bdanger_accept_invalid_(?:certs|hostnames)\(\s*true"),
    ("CRY-TLS-VERIFY", "csharp", r"\bDangerousAcceptAnyServerCertificateValidator\b"),
    ("CRY-TLS-VERIFY", "php", r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|['\"]verify_peer['\"]\s*=>\s*false"),
    ("CRY-TLS-VERIFY", "ruby", r"\bVERIFY_NONE\b"),
    ("CRY-TLS-VERIFY", "c", r"\bCURLOPT_SSL_VERIFYPEER\s*,\s*0"),
    ("CRY-TLS-VERIFY", "shell docker", r"\bcurl\b[^\n|;&]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)\b|\bwget\b[^\n|;&]*--no-check-certificate"),
    ("CRY-TLS-OLD", "java", r'SSLContext\s*\.\s*getInstance\(\s*"(?:SSL(?:v[23])?|TLSv1(?:\.1)?)"'),
    ("CRY-TLS-OLD", "go", r"\bMinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b"),
    ("CRY-TLS-OLD", "javascript", r"\bminVersion\s*:\s*['\"]TLSv1(?:\.1)?['\"]"),
    ("CRY-TLS-OLD", "conf", r"(?im)^\s*(?:ssl_protocols|SSLProtocol)\b[^;\n]*?(?<![-\w])\+?(?:SSLv[23]|TLSv1(?:\.1)?)(?![.\d])"),
    ("PQC-TLS", "go", r"\bMaxVersion\s*:\s*tls\.VersionTLS1[012]\b"),
    ("PQC-TLS", "go", r"\bCurvePreferences\s*:\s*\[\]tls\.CurveID\{(?![^}]*MLKEM)[^}]*\}"),
    ("PQC-TLS", "javascript", r"\bmaxVersion\s*:\s*['\"]TLSv1(?:\.[12])?['\"]"),
    ("PQC-TLS", "javascript", r"\becdhCurve\s*:\s*['\"](?!auto)(?![^'\"]*MLKEM)[^'\"]+['\"]"),
    ("PQC-TLS", "java", r'setEnabledProtocols\(\s*new\s+String\[\]\s*\{(?![^}]*TLSv1\.3)[^}]*\}'),
    ("PQC-TLS", "conf", r"(?im)^\s*ssl_protocols\b(?![^;\n]*TLSv1\.3)[^;\n]*;"),
    ("PQC-TLS", "conf", r"(?im)^\s*ssl_ecdh_curve\s+(?!auto)(?![^;\n]*MLKEM)[^;\n]+;"),
    ("PQC-TLS", "conf", r"(?im)^\s*ssl-default-(?:bind|server)-curves\s+(?![^\n]*MLKEM)[^\n]+"),
    ("PQC-SSH", "conf", r"(?im)^\s*KexAlgorithms[ =]+(?![+^-])(?![^\n]*(?:mlkem768|sntrup761))[^\n]+"),
    ("INJ-SQL", "javascript", r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*`" + _SQL_START + r"[^`]*\$\{"),
    ("INJ-SQL", "javascript", r"\.(?:query|execute|raw)\(\s*(['\"])" + _SQL_START + r"[^\n]*?\1\s*\+"),
    ("INJ-SQL", "java", r'\.(?:execute|executeQuery|executeUpdate|createQuery|createNativeQuery|prepareStatement)\(\s*"' + _SQL_START + r'[^"\n]*"\s*\+'),
    ("INJ-SQL", "go", r'\.(?:Query|QueryRow|Exec)(?:Context)?\((?:\s*\w+\s*,)?\s*(?:fmt\.Sprintf\(\s*["`]' + _SQL_START + r'|"' + _SQL_START + r'[^"\n]*"\s*\+)'),
    ("INJ-SQL", "csharp", r'new\s+\w*Command\(\s*(?:\$@?"' + _SQL_START + r'[^"]*\{|"' + _SQL_START + r'[^"\n]*"\s*\+)'),
    ("INJ-SQL", "php", r'(?:mysqli_query\([^,]+,|->(?:query|exec)\()\s*"' + _SQL_START + r'[^"]*(?:\$\w|"\s*\.)'),
    ("INJ-CMD", "javascript", r"(?<![\w.])(?:child_process\.|cp\.)?exec(?:Sync)?\(\s*(?:`[^`]*\$\{|['\"][^'\"\n]*['\"]\s*\+)"),
    ("INJ-CMD", "java", r'getRuntime\(\)\s*\.\s*exec\(\s*(?:"[^"\n]*"\s*\+|[a-z]\w*\s*[+)])'),
    ("INJ-CMD", "go", r'exec\.Command(?:Context)?\((?:\s*\w+\s*,)?\s*"(?:/bin/)?(?:ba)?sh"\s*,\s*"-c"\s*,\s*(?!["`][^"`]*["`]\s*\))'),
    ("INJ-CMD", "php", r"(?<![\w>])(?:exec|shell_exec|system|passthru|popen)\(\s*(?:\$|[^)\n]*\.\s*\$|\"[^\"\n]*\$)"),
    ("INJ-CMD", "ruby", r"(?<![\w.])(?:system|exec)\(\s*\"[^\"\n]*#\{"),
    ("INJ-CMD", "c", r"(?<![\w.>])(?:system|popen)\s*\(\s*[a-zA-Z_]\w*\s*[,)]"),
    ("INJ-EVAL", "javascript", r"(?<![\w.$])eval\(\s*(?!['\"][^'\"]*['\"]\s*\))|\bnew\s+Function\(\s*(?!\))[^)\n]*[a-z]\w*\s*\)"),
    ("INJ-EVAL", "php", r"(?<![\w>])eval\(\s*[^)\n]*\$"),
    ("INJ-DESER", "java", r"\bnew\s+ObjectInputStream\("),
    ("INJ-DESER", "csharp", r"\bnew\s+(?:BinaryFormatter|LosFormatter|NetDataContractSerializer)\("),
    ("INJ-DESER", "php", r"(?<![\w>])unserialize\(\s*\$"),
    ("INJ-DESER", "ruby", r"\bMarshal\.load\("),
    ("INJ-YAML", "ruby", r"\bYAML\.(?:unsafe_load|load)\("),
    ("INJ-HTML", "javascript", r"\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!\s*['\"`][^$\n]*['\"`]\s*;?\s*(?:$|\n))|\bdocument\.write\(\s*(?!['\"])"),
    ("CRY-RANDOM", "javascript", r"(?i)\b\w*(?:token|secret|password|nonce|otp|session_?id|api_?key)\w*\s*[:=]\s*[^;\n]*\bMath\.random\("),
    ("CRY-RANDOM", "java", r"(?i)\b\w*(?:token|secret|password|nonce|otp|salt)\w*\s*=\s*[^;\n]*\bnew\s+Random\("),
    ("CRY-JWT-VERIFY", "javascript", r"\balgorithms?\s*:\s*\[?\s*['\"]none['\"]"),
    ("CFG-PIPE-SH", "shell docker yaml", r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"),
]
_CRYPTO = [(langs.split(), re.compile(p), a, u) for langs, p, a, u in CRYPTO_RULES]
_PATTERNS = [(rule, langs.split(), re.compile(p)) for rule, langs, p in PATTERN_RULES]


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_patterns(sf: SourceFile) -> Iterator[CodeFinding]:
    text = blank_comments(sf.text, sf.lang)
    for langs, rx, algo, usage in _CRYPTO:
        if sf.lang not in langs:
            continue
        for m in rx.finditer(text):
            name = algo or canonical(m.group("a"))
            if algo == "ML-KEM" and "a" in rx.groupindex:
                name = f"ML-KEM-{m.group('a')}"
            if name:
                yield crypto_finding(sf, _line(text, m.start()), name, usage, key_size=_key_size(sf.lang, text, m))
    for rule, langs, rx in _PATTERNS:
        if sf.lang not in langs:
            continue
        for m in rx.finditer(text):
            start = m.start() + len(m.group(0)) - len(m.group(0).lstrip())
            crypto = CryptoUse(algorithm="ECDH", usage="confidencialidad") if rule in {"PQC-TLS", "PQC-SSH"} else None
            yield make(rule, sf, _line(text, start), crypto=crypto)


def _key_size(lang: str, text: str, m: re.Match) -> int | None:
    """Tamaño de clave RSA cuando aparece como literal junto a la llamada."""
    window = text[m.end(): m.end() + 200]
    rx = {
        "javascript": r"^[^)]*?modulusLength\s*:\s*(\d{3,5})",
        "java": r"^\)\s*;?\s*\w+\s*\.\s*initialize\(\s*(\d{3,5})",
        "go": r"^[^),]*,\s*(\d{3,5})\s*\)",
        "csharp": r"^\s*(\d{3,5})\s*\)",
        "ruby": r"^\.(?:new|generate)[( ]\s*(\d{3,5})",
    }.get(lang)
    hit = re.match(rx, window, re.S) if rx else None
    return int(hit.group(1)) if hit else None


# --- Secretos ---

_PEM_PRIVATE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\\n|\s)*(?P<v>[A-Za-z0-9+/=][^-]{20,})")
_TOKENS = re.compile(
    r"(?<![A-Za-z0-9])(?P<v>AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}"
    r"|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{20,}|sk-ant-[A-Za-z0-9_-]{30,}|sk_live_[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})(?![A-Za-z0-9])")
_SECRET_NAME = r"[\w.-]*(?:passw(?:or)?d|passwd|secret|api_?key|apikey|access_?token|auth_?token|private_?key|client_?secret|encryption_?key)[\w-]*"
_ASSIGNED = re.compile(r"(?i)(?<![\w$])['\"]?(?P<n>" + _SECRET_NAME + r")['\"]?[ \t]*(?::[ \t]*\w+[ \t]*)?(?:=>|:=|[:=])[ \t]*(?P<q>['\"])(?P<v>[^'\"\n]{8,200})(?P=q)")
_UNQUOTED = re.compile(r"(?im)^\s*(?:export\s+|-\s+)?(?P<n>" + _SECRET_NAME + r")[ \t]*[:=][ \t]*(?P<v>[^\s'\"#]{8,200})[ \t]*\r?$")
_URL_CREDS = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:(?P<v>[^\s:/@'\"{}$<>]{6,})@")
_PLACEHOLDER = re.compile(
    r"(?i)(\$\{|\{\{|<[^>]+>|%\(|\*{3,}|x{4,}|\.{3}|your|example|ejemplo|change_?me|dummy|placeholder|fake|sample|redacted"
    r"|os\.environ|process\.env|getenv|secretKeyRef|^(?:true|false|null|none)$)")


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def _looks_secret(value: str) -> bool:
    if _PLACEHOLDER.search(value) or " " in value or "/" in value[:1]:
        return False
    # Un identificador (snake_case, puntos) sin dígitos suele ser el nombre de un campo, no un secreto.
    if re.fullmatch(r"[A-Za-z_.:-]+|[A-Z][A-Z0-9_]+", value):
        return False
    return _entropy(value) >= 2.8


def find_secrets(text: str, lang: str) -> list[tuple[str, int, int]]:
    """Devuelve (regla, inicio, fin) del valor secreto, sin solaparse."""
    hits = [("SEC-KEY", *m.span("v")) for m in _PEM_PRIVATE.finditer(text)]
    hits += [("SEC-TOKEN", *m.span("v")) for m in _TOKENS.finditer(text) if not _PLACEHOLDER.search(m.group("v"))]
    generic = [_ASSIGNED, _URL_CREDS] + ([_UNQUOTED] if lang in {"conf", "yaml", "shell"} else [])
    for rx in generic:
        for m in rx.finditer(text):
            if _looks_secret(m.group("v")) and not any(s <= m.start("v") < e for _, s, e in hits):
                hits.append(("SEC-PASSWORD", *m.span("v")))
    return sorted(hits, key=lambda h: h[1])


def redact(text: str, lang: str = "conf") -> str:
    """Quita los secretos antes de enviar código a un LLM o escribirlo en un informe. Conserva las líneas."""
    for _, start, end in reversed(find_secrets(text, lang)):
        text = text[:start] + "[REDACTADO]" + "\n" * text.count("\n", start, end) + text[end:]
    return text


def scan_secrets(sf: SourceFile) -> Iterator[CodeFinding]:
    for rule, start, _ in find_secrets(sf.text, sf.lang):
        line = _line(sf.text, start)
        begin = sf.text.rfind("\n", 0, start) + 1
        end = sf.text.find("\n", start)
        raw = sf.text[begin: end if end != -1 else len(sf.text)]
        snippet = "clave privada PEM [REDACTADO]" if rule == "SEC-KEY" else redact(raw, sf.lang).strip()[:240]
        if rule != "SEC-KEY" and "[REDACTADO]" not in snippet:
            snippet = "[REDACTADO]"
        yield make(rule, sf, line, snippet=snippet)


# --- Reglas estructurales ---

_GHA_UNTRUSTED = re.compile(
    r"\$\{\{[^}]*github\.(?:head_ref|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))"
    r"|comment\.body|review\.body|head_commit\.message|discussion\.(?:title|body)))[^}]*\}\}")


def scan_config(sf: SourceFile) -> Iterator[CodeFinding]:
    lines = blank_comments(sf.text, sf.lang).split("\n")
    if sf.lang == "docker":
        froms = [i for i, ln in enumerate(lines, 1) if re.match(r"\s*FROM\s", ln, re.I)]
        if froms:
            users = [ln.split()[1] for ln in lines[froms[-1]:] if re.match(r"\s*USER\s+\S", ln, re.I)]
            if not users or users[-1].split(":")[0] in {"root", "0"}:
                yield make("CFG-DOCKER-ROOT", sf, froms[-1])
    if sf.lang == "yaml" and ".github/workflows/" in sf.path:
        run_indent: int | None = None
        for i, ln in enumerate(lines, 1):
            if not ln.strip():
                continue
            indent = len(ln) - len(ln.lstrip())
            m = re.match(r"\s*(?:-\s+)?(?=run\s*:)", ln)
            if m:
                run_indent = m.end()
            elif run_indent is not None and indent <= run_indent:
                run_indent = None
            if run_indent is not None and _GHA_UNTRUSTED.search(ln):
                yield make("CFG-GHA-INJ", sf, i)


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


_JS_CRYPTO_LIBS = {
    "elliptic": "solo curvas elípticas clásicas", "node-rsa": "solo RSA", "jsrsasign": "solo firmas clásicas",
    "node-forge": "sin ML-KEM ni ML-DSA", "crypto-js": "sin mantenimiento",
}


def scan_dependencies(sf: SourceFile) -> Iterator[CodeFinding]:
    """Versiones declaradas que no pueden hacer criptografía poscuántica."""
    text = blank_comments(sf.text, sf.lang)
    if sf.lang == "requirements" or sf.path.endswith("pyproject.toml"):
        for m in re.finditer(r"""(?im)^\s*["']?cryptography\s*(?:==|~=|<=?)\s*(\d[\w.]*)""", text):
            if _version_tuple(m.group(1)) < (48,):
                yield make("PQC-DEP", sf, _line(text, m.start(1)), note="cryptography incluye ML-KEM y ML-DSA en sus paquetes desde la versión 48.")
        for m in re.finditer(r"""(?im)^\s*["']?(pycrypto)\b(?!dome)""", text):
            yield make("PQC-DEP", sf, _line(text, m.start(1)), severity="HIGH", note="pycrypto está abandonado y tiene vulnerabilidades conocidas.")
    elif sf.lang == "gomod":
        m = re.search(r"(?m)^go\s+(\d+\.\d+)", text)
        if m and _version_tuple(m.group(1)) < (1, 24):
            yield make("PQC-DEP", sf, _line(text, m.start()), note="Go incluye ML-KEM y activa X25519MLKEM768 en TLS desde la versión 1.24.")
    elif sf.path.endswith("package.json"):
        for m in re.finditer(r'"(' + "|".join(map(re.escape, _JS_CRYPTO_LIBS)) + r')"\s*:\s*"', text):
            yield make("PQC-DEP", sf, _line(text, m.start()), note=f"{m.group(1)}: {_JS_CRYPTO_LIBS[m.group(1)]}.")
    elif sf.path.endswith("pom.xml"):
        m = re.search(r"<(?:java\.version|maven\.compiler\.(?:release|source))>\s*([\d.]+)", text)
        if m and _version_tuple(m.group(1).removeprefix("1."))[0] < 24:
            yield make("PQC-DEP", sf, _line(text, m.start()), severity="LOW",
                       note="El JDK incluye ML-KEM y ML-DSA desde la versión 24; antes hace falta Bouncy Castle.")


def scan_certificates(sf: SourceFile) -> Iterator[CodeFinding]:
    if "-----BEGIN CERTIFICATE-----" not in sf.text:
        return
    try:
        from cryptography import x509
    except ImportError:
        return
    kinds = {"RSAPublicKey": "RSA", "ECPublicKey": "EC", "DSAPublicKey": "DSA",
             "Ed25519PublicKey": "Ed25519", "Ed448PublicKey": "Ed448"}
    for m in re.finditer(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----", sf.text):
        try:
            cert = x509.load_pem_x509_certificate(m.group(0).encode())
            key = cert.public_key()
        except Exception:  # PEM de ejemplo o corrupto: no es un certificado utilizable
            continue
        algo = kinds.get(type(key).__name__)
        if algo:
            use = CryptoUse(algorithm=algo, usage="autenticidad", key_size=getattr(key, "key_size", None))
            yield make("PQC-CERT", sf, _line(sf.text, m.start()), crypto=use, snippet="certificado X.509",
                       note=f"Clave {algo}, vence el {cert.not_valid_after_utc:%Y-%m-%d}.")


# --- Punto de entrada ---


def _resolve_usage(sf: SourceFile, found: list[CodeFinding]) -> list[CodeFinding]:
    """Usa el resto del archivo para decidir si una clave ambigua cifra o firma, y para reconocer híbridos."""
    rules = {f.rule for f in found}
    algos = {f.crypto.algorithm for f in found if f.crypto}
    has_kem = any(a.startswith(("ML-KEM", "X25519MLKEM")) for a in algos)
    has_pq_sig = any(a.startswith(("ML-DSA", "SLH-DSA")) for a in algos)
    out = []
    for f in found:
        algo = f.crypto.algorithm if f.crypto else ""
        if f.rule == "PQC-KEY" and rules & {"PQC-KEX", "PQC-SIG"}:
            # Ante la duda gana la confidencialidad: es la que tiene riesgo retroactivo.
            usage: Usage = "confidencialidad" if "PQC-KEX" in rules else "autenticidad"
            f = crypto_finding(sf, f.line, algo, usage, key_size=f.crypto.key_size, curve=f.crypto.curve)
        hybrid = (f.rule == "PQC-KEX" and has_kem and algo in {"X25519", "X448", "ECDH", "EC"}) or (
            f.rule == "PQC-SIG" and has_pq_sig and algo in {"Ed25519", "Ed448", "ECDSA", "EC"})
        if hybrid:
            f = f.model_copy(update={
                "severity": "LOW", "confidence": 0.5,
                "explanation": "Aparece junto a un algoritmo poscuántico: probablemente es la mitad clásica de un esquema "
                               "híbrido. Conviene confirmar que ambos secretos se combinan y que no hay una ruta solo clásica."})
        out.append(f)
    return out


def scan_file(sf: SourceFile) -> list[CodeFinding]:
    from .pyrules import scan_python

    found = list(scan_secrets(sf))
    if sf.lang == "python":
        found += scan_python(sf)
    else:
        found += scan_patterns(sf)
    found += scan_config(sf)
    found += scan_dependencies(sf)
    found += scan_certificates(sf)
    return _resolve_usage(sf, _unique(found))


def _unique(found: list[CodeFinding]) -> list[CodeFinding]:
    seen: dict[tuple, CodeFinding] = {}
    for f in found:
        seen.setdefault((f.rule, f.line, f.crypto.algorithm if f.crypto else ""), f)
    return sorted(seen.values(), key=lambda f: (f.line, f.rule))
