import pytest

from centinelagents.kit import centinel_pqc as pqc


@pytest.mark.parametrize("suite", [pqc.SUITE_768, pqc.SUITE_1024])
def test_roundtrip_with_exported_keys(suite):
    key = pqc.EncryptionKey.load(pqc.EncryptionKey.generate(suite).export())
    public = pqc.PublicEncryptionKey.load(key.public().export())
    blob = pqc.encrypt(b"medical record", public, b"patients/v1")
    assert pqc.is_hybrid(blob)
    assert pqc.decrypt(blob, [key], b"patients/v1") == b"medical record"


def test_rejects_wrong_context_key_and_tampering():
    key, other = pqc.EncryptionKey.generate(), pqc.EncryptionKey.generate()
    blob = pqc.encrypt(b"data", key.public(), b"a")
    with pytest.raises(pqc.PQCError):
        pqc.decrypt(blob, [key], b"b")
    with pytest.raises(pqc.PQCError):
        pqc.decrypt(blob, [other], b"a")
    # One byte of each part is tested: header, key identifier, KEM and ciphertext.
    for i in (0, 4, 6, 20, len(blob) - 1):
        bad = bytearray(blob)
        bad[i] ^= 1
        with pytest.raises(pqc.PQCError):
            pqc.decrypt(bytes(bad), [key], b"a")
    for cut in (0, 3, 12, 13, 100, len(blob) - 1):
        with pytest.raises(pqc.PQCError):
            pqc.decrypt(blob[:cut], [key], b"a")


def test_key_rotation_and_legacy_data():
    old, new = pqc.EncryptionKey.generate(), pqc.EncryptionKey.generate()
    blob = pqc.encrypt(b"data", old.public())
    assert pqc.decrypt(blob, [new, old]) == b"data"
    assert pqc.decrypt(b"old format", [new], legacy=lambda b: b.upper()) == b"OLD FORMAT"
    # A damaged hybrid message is never downgraded to the old path.
    with pytest.raises(pqc.PQCError):
        pqc.decrypt(blob[:-1], [old], legacy=lambda b: b"downgraded")


def test_signature_needs_both_halves():
    key, other = pqc.SigningKey.generate(), pqc.SigningKey.generate()
    public = pqc.VerifyingKey.load(key.public().export())
    sig, foreign = key.sign(b"release", b"fw"), other.sign(b"release", b"fw")
    assert public.verify(sig, b"release", b"fw")
    assert not public.verify(sig, b"release", b"other")
    assert not public.verify(sig, b"other", b"fw")
    assert not public.verify(sig[:68] + foreign[68:], b"release", b"fw")  # someone else's ML-DSA
    assert not public.verify(foreign[:68] + sig[68:], b"release", b"fw")  # someone else's Ed25519
    assert not public.verify(sig[:68], b"release", b"fw") and not public.verify(b"", b"release", b"fw")
    assert pqc.SigningKey.load(key.export()).public().export() == key.public().export()


def test_bad_keys_raise_our_error():
    for load in (pqc.EncryptionKey.load, pqc.PublicEncryptionKey.load, pqc.SigningKey.load, pqc.VerifyingKey.load):
        for data in (b"", b"garbage", b"CPQs\x01short" * 2, b"CPQp\x02" + b"x" * 10, b"CPSs" + b"x" * 80, b"CPSp" + b"x" * 80):
            with pytest.raises(pqc.PQCError):
                load(data)
    pqc.self_test()
