"""Primitivas criptográficas do cofre.

Hierarquia de chaves (ver docs/crypto.md):
  senha mestra --Argon2id(auth)--> auth_hash   (autenticação)
  senha mestra --Argon2id(kdf_salt)--> KEK     (chave de embrulho)
  DEK aleatória de 32 bytes, embrulhada com AES-256-GCM pela KEK
  itens cifrados com AES-256-GCM pela DEK (AAD vincula usuário e item)
Somente primitivas das bibliotecas `cryptography` e `argon2-cffi` são usadas.
"""
from __future__ import annotations

import json
import os
import unicodedata
from dataclasses import asdict, dataclass
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12
KEY_SIZE = 32
SALT_SIZE = 16


class CryptoError(Exception):
    """Falha de criptografia (chave errada, dado adulterado ou formato inválido)."""


@dataclass(frozen=True)
class KdfParams:
    memory_kib: int = 65536
    time_cost: int = 3
    parallelism: int = 1

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, raw: str) -> "KdfParams":
        data = json.loads(raw)
        return cls(int(data["memory_kib"]), int(data["time_cost"]), int(data["parallelism"]))


def normalize_password(password: str) -> str:
    """NFKC evita divergência entre teclados/sistemas para a mesma senha digitada."""
    return unicodedata.normalize("NFKC", password)


def new_salt() -> bytes:
    return os.urandom(SALT_SIZE)


def new_dek() -> bytes:
    return os.urandom(KEY_SIZE)


def _hasher(params: KdfParams) -> PasswordHasher:
    return PasswordHasher(
        time_cost=params.time_cost,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=32,
        salt_len=16,
    )


def hash_password(password: str, params: KdfParams) -> str:
    return _hasher(params).hash(normalize_password(password))


def verify_password(encoded_hash: str, password: str) -> bool:
    try:
        return _hasher(KdfParams()).verify(encoded_hash, normalize_password(password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(encoded_hash: str, params: KdfParams) -> bool:
    try:
        return _hasher(params).check_needs_rehash(encoded_hash)
    except InvalidHashError:
        return True


def derive_kek(password: str, salt: bytes, params: KdfParams) -> bytes:
    return hash_secret_raw(
        secret=normalize_password(password).encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """nonce(12) || ciphertext||tag. O nonce é sempre novo (os.urandom)."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(blob) < NONCE_SIZE + 16:
        raise CryptoError("dado cifrado truncado")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], aad)
    except InvalidTag as exc:
        raise CryptoError("falha de autenticação") from exc


def _dek_aad(user_id: int) -> bytes:
    return b"dek:v1:" + str(user_id).encode()


def _item_aad(user_id: int, item_id: str) -> bytes:
    return f"item:v1:{user_id}:{item_id}".encode()


def wrap_dek(kek: bytes, dek: bytes, user_id: int) -> bytes:
    return seal(kek, dek, _dek_aad(user_id))


def unwrap_dek(kek: bytes, wrapped: bytes, user_id: int) -> bytes:
    return unseal(kek, wrapped, _dek_aad(user_id))


def encrypt_payload(dek: bytes, payload: dict[str, Any], user_id: int, item_id: str) -> bytes:
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return seal(dek, data, _item_aad(user_id, item_id))


def decrypt_payload(dek: bytes, blob: bytes, user_id: int, item_id: str) -> dict[str, Any]:
    data = unseal(dek, blob, _item_aad(user_id, item_id))
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError("payload inválido") from exc
