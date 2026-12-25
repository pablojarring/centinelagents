import pytest

from centinelagents.kit import centinel_pqc as pqc


@pytest.mark.parametrize("suite", [pqc.SUITE_768, pqc.SUITE_1024])
def test_roundtrip_with_exported_keys(suite):
    key = pqc.ClaveCifrado.importar(pqc.ClaveCifrado.generar(suite).exportar())
    public = pqc.ClavePublicaCifrado.importar(key.publica().exportar())
    blob = pqc.cifrar(b"historia clinica", public, b"pacientes/v1")
    assert pqc.es_hibrido(blob)
    assert pqc.descifrar(blob, [key], b"pacientes/v1") == b"historia clinica"


def test_rejects_wrong_context_key_and_tampering():
    key, other = pqc.ClaveCifrado.generar(), pqc.ClaveCifrado.generar()
    blob = pqc.cifrar(b"dato", key.publica(), b"a")
    with pytest.raises(pqc.ErrorPQC):
        pqc.descifrar(blob, [key], b"b")
    with pytest.raises(pqc.ErrorPQC):
        pqc.descifrar(blob, [other], b"a")
    # Se prueba un byte de cada parte: cabecera, identificador de clave, KEM y texto cifrado.
    for i in (0, 4, 6, 20, len(blob) - 1):
        bad = bytearray(blob)
        bad[i] ^= 1
        with pytest.raises(pqc.ErrorPQC):
            pqc.descifrar(bytes(bad), [key], b"a")
    for cut in (0, 3, 12, 13, 100, len(blob) - 1):
        with pytest.raises(pqc.ErrorPQC):
            pqc.descifrar(blob[:cut], [key], b"a")


def test_key_rotation_and_legacy_data():
    old, new = pqc.ClaveCifrado.generar(), pqc.ClaveCifrado.generar()
    blob = pqc.cifrar(b"dato", old.publica())
    assert pqc.descifrar(blob, [new, old]) == b"dato"
    assert pqc.descifrar(b"formato viejo", [new], legado=lambda b: b.upper()) == b"FORMATO VIEJO"
    # Un mensaje híbrido dañado nunca se degrada a la ruta antigua.
    with pytest.raises(pqc.ErrorPQC):
        pqc.descifrar(blob[:-1], [old], legado=lambda b: b"degradado")


def test_signature_needs_both_halves():
    key, other = pqc.ClaveFirma.generar(), pqc.ClaveFirma.generar()
    public = pqc.ClavePublicaFirma.importar(key.publica().exportar())
    sig, foreign = key.firmar(b"release", b"fw"), other.firmar(b"release", b"fw")
    assert public.verificar(sig, b"release", b"fw")
    assert not public.verificar(sig, b"release", b"otro")
    assert not public.verificar(sig, b"otra", b"fw")
    assert not public.verificar(sig[:68] + foreign[68:], b"release", b"fw")  # ML-DSA ajena
    assert not public.verificar(foreign[:68] + sig[68:], b"release", b"fw")  # Ed25519 ajena
    assert not public.verificar(sig[:68], b"release", b"fw") and not public.verificar(b"", b"release", b"fw")
    assert pqc.ClaveFirma.importar(key.exportar()).publica().exportar() == key.publica().exportar()


def test_bad_keys_raise_our_error():
    for load in (pqc.ClaveCifrado.importar, pqc.ClavePublicaCifrado.importar, pqc.ClaveFirma.importar, pqc.ClavePublicaFirma.importar):
        for data in (b"", b"basura", b"CPQs\x01corta" * 2, b"CPQp\x02" + b"x" * 10, b"CPFs" + b"x" * 80, b"CPFp" + b"x" * 80):
            with pytest.raises(pqc.ErrorPQC):
                load(data)
    pqc.autoprueba()
