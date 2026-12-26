"""Deterministic rule engine: the verifiable base the agents reason on.

Python is analyzed through its AST (`pyrules`). The other languages use regular expressions over the code
with comments blanked out, so a commented-out example does not count as a finding.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from .catalog import ALGORITHMS, REPLACEMENT, canonical
from .models import CodeFinding, CryptoUse, Severity, SourceFile, Usage

AGENT_CRYPTO, AGENT_SECRETS, AGENT_INJECTION, AGENT_CONFIG = "cryptography", "secrets", "injection", "configuration"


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
    # --- Post-quantum ---
    "PQC-KEX": RuleMeta(
        AGENT_CRYPTO, "Encryption or key agreement vulnerable to a quantum computer", "CWE-327", "HIGH", 0.9,
        "Shor breaks RSA, Diffie-Hellman and elliptic curves. Whoever captures this traffic or data today will be able to "
        "decrypt it once a sufficient quantum computer exists (harvest now, decrypt later).",
        REPLACEMENT["confidentiality"]),
    "PQC-SIG": RuleMeta(
        AGENT_CRYPTO, "Digital signature vulnerable to a quantum computer", "CWE-327", "MEDIUM", 0.9,
        "A quantum computer would allow these signatures to be forged. There is no retroactive risk for what was already verified, "
        "but there is for signatures that must remain valid for many years (firmware, documents, roots of trust).",
        REPLACEMENT["authenticity"]),
    "PQC-KEY": RuleMeta(
        AGENT_CRYPTO, "Classical asymmetric key with undetermined use", "CWE-327", "MEDIUM", 0.8,
        "A key vulnerable to Shor is generated or used, and this file does not show whether it encrypts or signs.",
        REPLACEMENT["undetermined"]),
    "PQC-TLS": RuleMeta(
        AGENT_CRYPTO, "TLS configuration that prevents post-quantum key exchange", "CWE-327", "HIGH", 0.85,
        "The X25519MLKEM768 hybrid exchange only exists in TLS 1.3 and must be among the allowed groups. "
        "This configuration pins classical versions or curves, so traffic captured today will be decryptable.",
        "Allow TLS 1.3 and put X25519MLKEM768 as the first group, with X25519 as the alternative. "
        "Requires OpenSSL ≥ 3.5, Go ≥ 1.24 or equivalent."),
    "PQC-SSH": RuleMeta(
        AGENT_CRYPTO, "SSH limited to classical key exchanges", "CWE-327", "HIGH", 0.9,
        "The KexAlgorithms list excludes the post-quantum hybrid exchanges that OpenSSH already offers by default.",
        "Put mlkem768x25519-sha256 at the start of KexAlgorithms (OpenSSH ≥ 9.9) or remove the directive on OpenSSH ≥ 10."),
    "PQC-CERT": RuleMeta(
        AGENT_CRYPTO, "Certificate with a classical key in the repository", "CWE-327", "LOW", 0.95,
        "The certificate uses a public key vulnerable to Shor.",
        "Inventory it, automate its renewal and issue ML-DSA certificates when your certificate authority offers them."),
    "PQC-DEP": RuleMeta(
        AGENT_CRYPTO, "Version that blocks the post-quantum migration", "CWE-1104", "MEDIUM", 0.9,
        "The declared version does not include the post-quantum algorithms standardized by NIST.",
        "Update to a version that supports ML-KEM and ML-DSA."),
    # --- Classical cryptography ---
    "CRY-HASH": RuleMeta(
        AGENT_CRYPTO, "Broken hash function", "CWE-328", "MEDIUM", 0.65,
        "MD5 and SHA-1 have practical collisions. It is serious if it protects integrity, signatures or identity; "
        "less so if it is only a cache key.",
        "Use SHA-256 or higher. In Python, if it is not for security, declare it with usedforsecurity=False."),
    "CRY-CIPHER": RuleMeta(
        AGENT_CRYPTO, "Obsolete symmetric encryption", "CWE-327", "HIGH", 0.9,
        "DES, 3DES, RC2, RC4 and Blowfish can be broken with classical resources.",
        "Use AES-256-GCM or ChaCha20-Poly1305 with a unique nonce per message."),
    "CRY-ECB": RuleMeta(
        AGENT_CRYPTO, "Encryption in ECB mode", "CWE-327", "HIGH", 0.9,
        "ECB encrypts equal blocks equally: it leaks patterns and does not detect tampering.",
        "Use AES-256-GCM with a unique nonce per message."),
    "CRY-PWHASH": RuleMeta(
        AGENT_CRYPTO, "Password protected with a fast hash", "CWE-916", "HIGH", 0.8,
        "General-purpose hashes allow billions of passwords to be tried per second.",
        "Use Argon2id, scrypt or bcrypt with a per-user salt."),
    "CRY-RANDOM": RuleMeta(
        AGENT_CRYPTO, "Secret value produced by a predictable generator", "CWE-338", "HIGH", 0.8,
        "The generator is predictable from a few outputs; an attacker can guess the token.",
        "Use a cryptographic generator (secrets in Python, crypto.randomBytes in Node, SecureRandom in Java)."),
    "CRY-TLS-VERIFY": RuleMeta(
        AGENT_CONFIG, "TLS certificate verification disabled", "CWE-295", "HIGH", 0.9,
        "Anyone on the network can impersonate the server and read or alter the traffic. No algorithm, "
        "not even a post-quantum one, protects a connection that does not authenticate the other end.",
        "Enable verification and, if there is an internal authority, add its certificate to the trust store."),
    "CRY-TLS-OLD": RuleMeta(
        AGENT_CONFIG, "Obsolete TLS/SSL version allowed", "CWE-326", "HIGH", 0.9,
        "SSLv3, TLS 1.0 and TLS 1.1 are retired and have known attacks.",
        "Allow only TLS 1.2 and 1.3."),
    "CRY-JWT-VERIFY": RuleMeta(
        AGENT_CRYPTO, "JWT accepted without verifying its signature", "CWE-347", "HIGH", 0.85,
        "An unverified token may have been made up by anyone.",
        "Always verify the signature with an explicit list of algorithms."),
    # --- Secrets ---
    "SEC-KEY": RuleMeta(
        AGENT_SECRETS, "Private key in the repository", "CWE-321", "CRITICAL", 0.95,
        "Whoever has access to the code (or its history) has the key.",
        "Revoke and rotate it, remove it from the repository and its history, and use a secrets manager."),
    "SEC-TOKEN": RuleMeta(
        AGENT_SECRETS, "Service credential in the code", "CWE-798", "CRITICAL", 0.95,
        "The format matches a real credential from a provider.",
        "Revoke it at the provider, rotate it and read it from a secrets manager."),
    "SEC-PASSWORD": RuleMeta(
        AGENT_SECRETS, "Hard-coded secret", "CWE-798", "HIGH", 0.65,
        "It looks like a literal secret. It stays in the git history even if it is deleted later.",
        "Rotate it and read it from an environment variable or a secrets manager."),
    # --- Injection ---
    "INJ-SQL": RuleMeta(
        AGENT_INJECTION, "SQL query built with dynamic text", "CWE-89", "HIGH", 0.8,
        "If any of the values comes from outside, it allows the database to be read or modified.",
        "Use query parameters instead of concatenating or interpolating."),
    "INJ-CMD": RuleMeta(
        AGENT_INJECTION, "System command built with dynamic text", "CWE-78", "HIGH", 0.8,
        "If any of the values comes from outside, it allows arbitrary commands to be executed.",
        "Pass the arguments as a list, without a shell."),
    "INJ-EVAL": RuleMeta(
        AGENT_INJECTION, "Dynamic code evaluation", "CWE-95", "HIGH", 0.65,
        "Running text as code allows the process to be taken over if that text can be manipulated.",
        "Replace it with a data parser (ast.literal_eval, JSON) or a table of allowed functions."),
    "INJ-DESER": RuleMeta(
        AGENT_INJECTION, "Insecure deserialization", "CWE-502", "HIGH", 0.65,
        "Deserializing data that can be manipulated in this format allows code execution.",
        "Use JSON or another data-only format; if unavoidable, verify a signature or a MAC first."),
    "INJ-YAML": RuleMeta(
        AGENT_INJECTION, "Insecure YAML loading", "CWE-502", "HIGH", 0.85,
        "The loader allows arbitrary objects to be instantiated from the document.",
        "Use yaml.safe_load."),
    "INJ-HTML": RuleMeta(
        AGENT_INJECTION, "HTML or template generated with dynamic text", "CWE-79", "MEDIUM", 0.6,
        "Without escaping, it allows scripts to run in the browser or code in the template.",
        "Use auto-escaping templates or textContent; sanitize if HTML is needed."),
    "INJ-PATH": RuleMeta(
        AGENT_INJECTION, "Archive extraction without path validation", "CWE-22", "MEDIUM", 0.6,
        "A malicious archive can write outside the destination.",
        'In tarfile, use extractall(..., filter="data").'),
    # --- Configuration ---
    "CFG-DEBUG": RuleMeta(
        AGENT_CONFIG, "Debug mode enabled", "CWE-489", "MEDIUM", 0.7,
        "It exposes internal traces and, in Flask, a console that runs code.",
        "Turn it off and control it with an environment variable."),
    "CFG-DOCKER-ROOT": RuleMeta(
        AGENT_CONFIG, "Container running as root", "CWE-250", "LOW", 0.8,
        "A flaw in the application gives root privileges inside the container.",
        "Create an unprivileged user and switch to it with USER."),
    "CFG-PIPE-SH": RuleMeta(
        AGENT_CONFIG, "Download executed without verification", "CWE-494", "MEDIUM", 0.75,
        "Whatever the server returns at that moment is executed, without checking its integrity.",
        "Pin the version and verify a hash or a signature before running it."),
    "CFG-GHA-INJ": RuleMeta(
        AGENT_CONFIG, "Injection in a GitHub Actions workflow", "CWE-94", "HIGH", 0.85,
        "A title, branch or comment controlled by a third party is inserted into the script and executed.",
        "Pass the value through an environment variable (env:) and use it in quotes."),
    "INV-CRYPTO": RuleMeta(
        AGENT_CRYPTO, "Inventoried cryptographic use", "", "INFO", 0.9, "Algorithm with no known weakness.", ""),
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


def crypto_finding(sf: SourceFile, line: int, algorithm: str, usage: Usage = "undetermined", *,
                   key_size: int | None = None, curve: str | None = None) -> CodeFinding:
    """Chooses the rule based on what the catalog says about the algorithm and its use."""
    info = ALGORITHMS[algorithm]
    use = CryptoUse(algorithm=algorithm, usage=usage, key_size=key_size, curve=curve)
    if algorithm == "AES-ECB":
        return make("CRY-ECB", sf, line, crypto=use)
    if info.status == "resistant":
        return make("INV-CRYPTO", sf, line, crypto=use)
    if info.status == "weak":
        return make("CRY-HASH" if info.primitive == "hash" else "CRY-CIPHER", sf, line, crypto=use)
    rule = {"confidentiality": "PQC-KEX", "authenticity": "PQC-SIG"}.get(usage, "PQC-KEY")
    if key_size and key_size < 2048 and algorithm.startswith(("RSA", "DSA", "DH")):
        return make(rule, sf, line, crypto=use, severity="CRITICAL",
                    note=f"Also, {key_size} bits is not enough even against classical computers.")
    return make(rule, sf, line, crypto=use)


# --- Comments ---

_C_TOKENS = re.compile(
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`|(?P<c>//[^\n]*|/\*.*?\*/)', re.S)
_HASH_TOKENS = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|(?P<c>(?<![^\s;])#[^\n]*)')
_C_LANGS = {"javascript", "java", "go", "rust", "csharp", "c", "gomod"}
_HASH_LANGS = {"shell", "yaml", "conf", "docker", "requirements", "ruby"}


def blank_comments(text: str, lang: str) -> str:
    """Replaces comments with spaces without moving lines or columns."""
    def blank(m: re.Match) -> str:
        return re.sub(r"[^\n]", " ", m.group(0)) if m.group("c") else m.group(0)

    if lang in _C_LANGS or lang == "php":
        text = _C_TOKENS.sub(blank, text)
    if lang in _HASH_LANGS or lang == "php":
        text = _HASH_TOKENS.sub(blank, text)
    return text


# --- Cryptographic rules by language: (languages, pattern, algorithm, usage) ---
# If the algorithm is None it is taken from group "a" and normalized with the catalog.

C, A, U = "confidentiality", "authenticity", "undetermined"
_JCA_SIG = r'Signature\s*\.\s*getInstance\(\s*"[^"]*'

CRYPTO_RULES: list[tuple[str, str, str | None, Usage]] = [
    # JavaScript / TypeScript
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]", "RSA", U),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]rsa-pss['\"]", "RSA-Signature", A),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"]", "EC", U),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"]dsa['\"]", "DSA", A),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<a>ed25519|ed448)['\"]", None, A),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<a>x25519|x448|dh)['\"]", None, C),
    ("javascript", r"generateKeyPair(?:Sync)?\(\s*['\"](?P<a>ml-(?:kem|dsa)-\d+)['\"]", None, U),
    ("javascript", r"\bcreateECDH\(", "ECDH", C),
    ("javascript", r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\(", "DH", C),
    ("javascript", r"\b(?:publicEncrypt|privateDecrypt)\(", "RSA-OAEP", C),
    ("javascript", r"\bcreate(?:Sign|Verify)\(\s*['\"]RSA", "RSA-Signature", A),
    ("javascript", r"\bname\s*:\s*['\"]RSA-OAEP['\"]", "RSA-OAEP", C),
    ("javascript", r"\bname\s*:\s*['\"](?P<a>RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519)['\"]", None, A),
    ("javascript", r"\bname\s*:\s*['\"](?P<a>ECDH|X25519)['\"]", None, C),
    ("javascript", r"\bpki\s*\.\s*rsa\s*\.\s*generateKeyPair\(", "RSA", U),
    ("javascript", r"\bnew\s+NodeRSA\(", "RSA", U),
    ("javascript", r"\bnew\s+(?:elliptic\.)?EC\(\s*['\"]", "EC", U),
    ("javascript", r"\bnacl\s*\.\s*box\b", "X25519", C),
    ("javascript", r"\bnacl\s*\.\s*sign\b", "Ed25519", A),
    ("javascript", r"\balgorithms?['\"]?\s*:\s*\[?\s*['\"](?:RS|PS)(?:256|384|512)['\"]", "RSA-Signature", A),
    ("javascript", r"\balgorithms?['\"]?\s*:\s*\[?\s*['\"]ES(?:256K?|384|512)['\"]", "ECDSA", A),
    ("javascript", r"\bsetProtectedHeader\(\s*\{[^}]*alg['\"]?\s*:\s*['\"](?:RS|PS)\d", "RSA-Signature", A),
    ("javascript", r"\bcreateHash\(\s*['\"](?P<a>md4|md5|sha1|sha256|sha384|sha512)['\"]", None, "integrity"),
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
    ("java", _JCA_SIG + r"(?:withRSA|RSASSA-PSS)", "RSA-Signature", A),
    ("java", _JCA_SIG + r"Ed(?:DSA|25519|448)", "Ed25519", A),
    ("java", _JCA_SIG + r"ML-DSA", "ML-DSA", A),
    ("java", r'MessageDigest\s*\.\s*getInstance\(\s*"(?P<a>MD4|MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512)"', None, "integrity"),
    ("java", r"\bSignatureAlgorithm\s*\.\s*(?:RS|PS)\d{3}\b|\bAlgorithm\s*\.\s*RSA\d{3}\(", "RSA-Signature", A),
    ("java", r"\bSignatureAlgorithm\s*\.\s*ES\d{3}\b|\bAlgorithm\s*\.\s*ECDSA\d{3}\(", "ECDSA", A),
    # Go
    ("go", r"\brsa\.Generate(?:MultiPrime)?Key\(", "RSA", U),
    ("go", r"\brsa\.(?:En|De)crypt(?:OAEP|PKCS1v15)\w*\(", "RSA-OAEP", C),
    ("go", r"\brsa\.(?:Sign|Verify)\w+\(", "RSA-Signature", A),
    ("go", r"\becdsa\.(?:GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(", "ECDSA", A),
    ("go", r"\becdh\.P(?:256|384|521)\(\)", "ECDH", C),
    ("go", r"\becdh\.X25519\(\)|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(|\bbox\.(?:Seal|Open|GenerateKey)\w*\(", "X25519", C),
    ("go", r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\(", "Ed25519", A),
    ("go", r"\bmlkem\.(?:Generate|New(?:En|De)capsulation)Key(?P<a>768|1024)\(", "ML-KEM", C),
    ("go", r"\bhpke\.MLKEM\w+\(\)", "ML-KEM", C),
    ("go", r"\bmldsa\.(?:GenerateKey|MLDSA\d+)\(", "ML-DSA", A),
    ("go", r"\b(?P<a>md5|sha1|sha256|sha512)\.(?:New|Sum\w*)\(", None, "integrity"),
    ("go", r"\bdes\.NewCipher\(", "DES", C),
    ("go", r"\bdes\.NewTripleDESCipher\(", "3DES", C),
    ("go", r"\brc4\.NewCipher\(", "RC4", C),
    ("go", r"\baes\.NewCipher\(", "AES", C),
    ("go", r"\bjwt\.SigningMethod(?:RS|PS)\d{3}\b", "RSA-Signature", A),
    ("go", r"\bjwt\.SigningMethodES\d{3}\b", "ECDSA", A),
    # Rust
    ("rust", r"\bRsaPrivateKey::(?:new|from_\w+)\(|\bRsa::generate\w*\(", "RSA", U),
    ("rust", r"\b(?:Oaep|Pkcs1v15Encrypt)\b\s*(?:::|[,)])", "RSA-OAEP", C),
    ("rust", r"\b(?:EphemeralSecret|StaticSecret|ReusableSecret)::(?:random|new)\w*\(", "X25519", C),
    ("rust", r"\bagreement::(?:X25519|ECDH_P\d+)\b", "ECDH", C),
    ("rust", r"\bEd25519KeyPair::\w+\(|\bed25519_dalek::", "Ed25519", A),
    ("rust", r"\bEcdsaKeyPair::\w+\(|\b(?:p256|p384|k256)::ecdsa\b", "ECDSA", A),
    ("rust", r"\b[Mm]d5::(?:compute|new|digest)\(", "MD5", "integrity"),
    ("rust", r"\b[Ss]ha1::(?:new|digest)\(", "SHA-1", "integrity"),
    ("rust", r"\bMlKem(?P<a>512|768|1024)\b", "ML-KEM", C),
    # C#
    ("csharp", r"\bRSA\.Create\(|\bnew\s+RSA(?:CryptoServiceProvider|Cng)\(", "RSA", U),
    ("csharp", r"\bECDsa\.Create\(|\bnew\s+ECDsaCng\(", "ECDSA", A),
    ("csharp", r"\bECDiffieHellman\.Create\(|\bnew\s+ECDiffieHellmanCng\(", "ECDH", C),
    ("csharp", r"\bDSA\.Create\(", "DSA", A),
    ("csharp", r"\b(?P<a>MD5|SHA1|SHA256|SHA384|SHA512)\.(?:Create|HashData)\(", None, "integrity"),
    ("csharp", r"\bnew\s+(?P<a>MD5|SHA1|DES|TripleDES|RC2)CryptoServiceProvider\(", None, U),
    ("csharp", r"\b(?P<a>TripleDES|DES|RC2)\.Create\(", None, C),
    ("csharp", r"\bCipherMode\.ECB\b", "AES-ECB", C),
    ("csharp", r"\bMLKem\.\w+\(", "ML-KEM", C),
    ("csharp", r"\bMLDsa\.\w+\(", "ML-DSA", A),
    # PHP
    ("php", r"\bopenssl_pkey_new\(", "RSA", U),
    ("php", r"\bopenssl_(?:public_encrypt|private_decrypt|seal)\(", "RSA-OAEP", C),
    ("php", r"\bopenssl_(?:sign|verify)\(", "RSA-Signature", A),
    ("php", r"\bsodium_crypto_(?:box|kx)\w*\(", "X25519", C),
    ("php", r"\bsodium_crypto_sign\w*\(", "Ed25519", A),
    ("php", r"(?<![\w>:$])(?P<a>md5|sha1)\(", None, "integrity"),
    # Ruby
    ("ruby", r"\bOpenSSL::PKey::RSA\b", "RSA", U),
    ("ruby", r"\bOpenSSL::PKey::EC\b", "EC", U),
    ("ruby", r"\bOpenSSL::PKey::DH\b", "DH", C),
    ("ruby", r"\bDigest::(?P<a>MD5|SHA1|SHA256|SHA512)\b", None, "integrity"),
    # C / C++
    ("c", r"\bRSA_generate_key(?:_ex)?\s*\(|\bEVP_RSA_gen\s*\(|\bEVP_PKEY_CTX_set_rsa_keygen_bits\s*\(", "RSA", U),
    ("c", r"\bRSA_(?:public_encrypt|private_decrypt)\s*\(", "RSA-OAEP", C),
    ("c", r"\bRSA_(?:sign|verify)\s*\(", "RSA-Signature", A),
    ("c", r"\bECDSA_(?:do_)?(?:sign|verify)\w*\s*\(", "ECDSA", A),
    ("c", r"\bECDH_compute_key\s*\(", "ECDH", C),
    ("c", r"\bEC_KEY_generate_key\s*\(|\bEVP_EC_gen\s*\(", "EC", U),
    ("c", r"\bDH_(?:generate_key|compute_key)\s*\(", "DH", C),
    ("c", r"\bcrypto_(?:box|kx)_\w*(?:keypair|easy|seal|keys)\s*\(", "X25519", C),
    ("c", r"\b(?:EVP_md5|MD5_Init|MD5)\s*\(", "MD5", "integrity"),
    ("c", r"\b(?:EVP_sha1|SHA1_Init|SHA1)\s*\(", "SHA-1", "integrity"),
    ("c", r"\bEVP_des_ede3\w*\s*\(", "3DES", C),
    ("c", r"\bEVP_des_(?!ede)\w*\s*\(", "DES", C),
    ("c", r"\bEVP_rc4\s*\(", "RC4", C),
    ("c", r"\bEVP_aes_\d+_ecb\s*\(", "AES-ECB", C),
    ("c", r"\bOQS_KEM_new\s*\(", "ML-KEM", C),
]

# --- Other rules: (rule, languages, pattern) ---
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
            crypto = CryptoUse(algorithm="ECDH", usage="confidentiality") if rule in {"PQC-TLS", "PQC-SSH"} else None
            yield make(rule, sf, _line(text, start), crypto=crypto)


def _key_size(lang: str, text: str, m: re.Match) -> int | None:
    """RSA key size when it appears as a literal next to the call."""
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


# --- Secrets ---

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
    # An identifier (snake_case, dots) without digits is usually a field name, not a secret.
    if re.fullmatch(r"[A-Za-z_.:-]+|[A-Z][A-Z0-9_]+", value):
        return False
    return _entropy(value) >= 2.8


def find_secrets(text: str, lang: str) -> list[tuple[str, int, int]]:
    """Returns (rule, start, end) of the secret value, without overlaps."""
    hits = [("SEC-KEY", *m.span("v")) for m in _PEM_PRIVATE.finditer(text)]
    hits += [("SEC-TOKEN", *m.span("v")) for m in _TOKENS.finditer(text) if not _PLACEHOLDER.search(m.group("v"))]
    generic = [_ASSIGNED, _URL_CREDS] + ([_UNQUOTED] if lang in {"conf", "yaml", "shell"} else [])
    for rx in generic:
        for m in rx.finditer(text):
            if _looks_secret(m.group("v")) and not any(s <= m.start("v") < e for _, s, e in hits):
                hits.append(("SEC-PASSWORD", *m.span("v")))
    return sorted(hits, key=lambda h: h[1])


def redact(text: str, lang: str = "conf") -> str:
    """Removes secrets before sending code to an LLM or writing it in a report. Keeps the lines."""
    for _, start, end in reversed(find_secrets(text, lang)):
        text = text[:start] + "[REDACTED]" + "\n" * text.count("\n", start, end) + text[end:]
    return text


def scan_secrets(sf: SourceFile) -> Iterator[CodeFinding]:
    for rule, start, _ in find_secrets(sf.text, sf.lang):
        line = _line(sf.text, start)
        begin = sf.text.rfind("\n", 0, start) + 1
        end = sf.text.find("\n", start)
        raw = sf.text[begin: end if end != -1 else len(sf.text)]
        snippet = "PEM private key [REDACTED]" if rule == "SEC-KEY" else redact(raw, sf.lang).strip()[:240]
        if rule != "SEC-KEY" and "[REDACTED]" not in snippet:
            snippet = "[REDACTED]"
        yield make(rule, sf, line, snippet=snippet)


# --- Structural rules ---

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
    "elliptic": "classical elliptic curves only", "node-rsa": "RSA only", "jsrsasign": "classical signatures only",
    "node-forge": "no ML-KEM or ML-DSA", "crypto-js": "unmaintained",
}


def scan_dependencies(sf: SourceFile) -> Iterator[CodeFinding]:
    """Declared versions that cannot do post-quantum cryptography."""
    text = blank_comments(sf.text, sf.lang)
    if sf.lang == "requirements" or sf.path.endswith("pyproject.toml"):
        for m in re.finditer(r"""(?im)^\s*["']?cryptography\s*(?:==|~=|<=?)\s*(\d[\w.]*)""", text):
            if _version_tuple(m.group(1)) < (48,):
                yield make("PQC-DEP", sf, _line(text, m.start(1)), note="cryptography ships ML-KEM and ML-DSA in its packages since version 48.")
        for m in re.finditer(r"""(?im)^\s*["']?(pycrypto)\b(?!dome)""", text):
            yield make("PQC-DEP", sf, _line(text, m.start(1)), severity="HIGH", note="pycrypto is abandoned and has known vulnerabilities.")
    elif sf.lang == "gomod":
        m = re.search(r"(?m)^go\s+(\d+\.\d+)", text)
        if m and _version_tuple(m.group(1)) < (1, 24):
            yield make("PQC-DEP", sf, _line(text, m.start()), note="Go includes ML-KEM and enables X25519MLKEM768 in TLS since version 1.24.")
    elif sf.path.endswith("package.json"):
        for m in re.finditer(r'"(' + "|".join(map(re.escape, _JS_CRYPTO_LIBS)) + r')"\s*:\s*"', text):
            yield make("PQC-DEP", sf, _line(text, m.start()), note=f"{m.group(1)}: {_JS_CRYPTO_LIBS[m.group(1)]}.")
    elif sf.path.endswith("pom.xml"):
        m = re.search(r"<(?:java\.version|maven\.compiler\.(?:release|source))>\s*([\d.]+)", text)
        if m and _version_tuple(m.group(1).removeprefix("1."))[0] < 24:
            yield make("PQC-DEP", sf, _line(text, m.start()), severity="LOW",
                       note="The JDK includes ML-KEM and ML-DSA since version 24; earlier versions need Bouncy Castle.")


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
        except Exception:  # sample or corrupt PEM: not a usable certificate
            continue
        algo = kinds.get(type(key).__name__)
        if algo:
            use = CryptoUse(algorithm=algo, usage="authenticity", key_size=getattr(key, "key_size", None))
            yield make("PQC-CERT", sf, _line(sf.text, m.start()), crypto=use, snippet="X.509 certificate",
                       note=f"{algo} key, expires on {cert.not_valid_after_utc:%Y-%m-%d}.")


# --- Entry point ---


def _resolve_usage(sf: SourceFile, found: list[CodeFinding]) -> list[CodeFinding]:
    """Uses the rest of the file to decide whether an ambiguous key encrypts or signs, and to recognize hybrids."""
    rules = {f.rule for f in found}
    algos = {f.crypto.algorithm for f in found if f.crypto}
    has_kem = any(a.startswith(("ML-KEM", "X25519MLKEM")) for a in algos)
    has_pq_sig = any(a.startswith(("ML-DSA", "SLH-DSA")) for a in algos)
    out = []
    for f in found:
        algo = f.crypto.algorithm if f.crypto else ""
        if f.rule == "PQC-KEY" and rules & {"PQC-KEX", "PQC-SIG"}:
            # When in doubt confidentiality wins: it is the one with retroactive risk.
            usage: Usage = "confidentiality" if "PQC-KEX" in rules else "authenticity"
            f = crypto_finding(sf, f.line, algo, usage, key_size=f.crypto.key_size, curve=f.crypto.curve)
        hybrid = (f.rule == "PQC-KEX" and has_kem and algo in {"X25519", "X448", "ECDH", "EC"}) or (
            f.rule == "PQC-SIG" and has_pq_sig and algo in {"Ed25519", "Ed448", "ECDSA", "EC"})
        if hybrid:
            f = f.model_copy(update={
                "severity": "LOW", "confidence": 0.5,
                "explanation": "It appears next to a post-quantum algorithm: it is probably the classical half of a hybrid "
                               "scheme. Confirm that both secrets are combined and that there is no classical-only path."})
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
