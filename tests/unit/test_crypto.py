import pytest

from cofre import crypto

FAST = crypto.KdfParams(memory_kib=64, time_cost=1, parallelism=1)


def test_roundtrip_payload():
    dek = crypto.new_dek()
    payload = {"username": "ana", "password": "s3nh@-ç", "notes": "olá"}
    blob = crypto.encrypt_payload(dek, payload, 1, "item-1")
    assert crypto.decrypt_payload(dek, blob, 1, "item-1") == payload


def test_aad_errada_falha():
    dek = crypto.new_dek()
    blob = crypto.encrypt_payload(dek, {"password": "x"}, 1, "item-1")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_payload(dek, blob, 2, "item-1")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_payload(dek, blob, 1, "item-2")


def test_byte_alterado_falha():
    dek = crypto.new_dek()
    blob = bytearray(crypto.encrypt_payload(dek, {"password": "x"}, 1, "i"))
    blob[-1] ^= 0x01
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_payload(dek, bytes(blob), 1, "i")


def test_payload_truncado_falha():
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_payload(crypto.new_dek(), b"curto", 1, "i")


def test_nonce_nunca_repete():
    dek = crypto.new_dek()
    blobs = {crypto.encrypt_payload(dek, {"p": "x"}, 1, "i")[:12] for _ in range(200)}
    assert len(blobs) == 200


def test_wrap_unwrap_e_senha_errada():
    salt, dek = crypto.new_salt(), crypto.new_dek()
    kek = crypto.derive_kek("senha-mestra-correta", salt, FAST)
    wrapped = crypto.wrap_dek(kek, dek, 7)
    assert crypto.unwrap_dek(kek, wrapped, 7) == dek
    wrong = crypto.derive_kek("senha-mestra-errada!", salt, FAST)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_dek(wrong, wrapped, 7)
    with pytest.raises(crypto.CryptoError):
        crypto.unwrap_dek(kek, wrapped, 8)


def test_hash_e_verificacao():
    h = crypto.hash_password("minha-senha-longa", FAST)
    assert crypto.verify_password(h, "minha-senha-longa")
    assert not crypto.verify_password(h, "outra")
    assert not crypto.verify_password("lixo", "x")
    assert not crypto.needs_rehash(h, FAST)
    assert crypto.needs_rehash(h, crypto.KdfParams(memory_kib=128, time_cost=2, parallelism=1))


def test_normalizacao_unicode():
    composed, decomposed = "caf\u00e9-senha-longa", "cafe\u0301-senha-longa"
    h = crypto.hash_password(composed, FAST)
    assert crypto.verify_password(h, decomposed)


def test_kdf_params_json():
    assert crypto.KdfParams.from_json(FAST.to_json()) == FAST
