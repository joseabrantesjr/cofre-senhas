"""Regras de negócio do cofre (independentes de Flask, portanto testáveis isoladamente)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping
from urllib.parse import urlsplit

from cofre import crypto, store
from cofre.config import Settings
from cofre.db import transaction

MIN_MASTER_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")


class ServiceError(Exception):
    """Erro de regra de negócio com mensagem segura para o usuário."""


class ValidationError(ServiceError):
    pass


class AuthError(ServiceError):
    pass


class Locked(ServiceError):
    pass


class NotFound(ServiceError):
    pass


def now_iso(delta: timedelta | None = None) -> str:
    moment = datetime.now(timezone.utc) + (delta or timedelta())
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def params_of(settings: Settings) -> crypto.KdfParams:
    return crypto.KdfParams(settings.argon2_memory_kib, settings.argon2_time_cost, settings.argon2_parallelism)


def ip_hash(settings: Settings, ip: str) -> str:
    return hmac.new(settings.audit_key, ip.encode(), hashlib.sha256).hexdigest()


def audit(conn: sqlite3.Connection, settings: Settings, user_id: int, event: str,
          ip: str | None = None, item_id: str | None = None) -> None:
    store.add_audit(conn, user_id, event, item_id, ip_hash(settings, ip) if ip else None, now_iso())


def _check_master(password: str) -> None:
    if len(password) < MIN_MASTER_LENGTH:
        raise ValidationError(f"A senha mestra deve ter pelo menos {MIN_MASTER_LENGTH} caracteres.")
    if len(password) > 256:
        raise ValidationError("A senha mestra deve ter no máximo 256 caracteres.")


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 254:
        raise ValidationError("Informe um e-mail válido.")
    return email


# ------------------------------------------------------------------ contas
def register_user(conn: sqlite3.Connection, settings: Settings, email: str, password: str) -> int:
    email = normalize_email(email)
    _check_master(password)
    params = params_of(settings)
    salt, dek = crypto.new_salt(), crypto.new_dek()
    auth_hash = crypto.hash_password(password, params)
    kek = crypto.derive_kek(password, salt, params)
    now = now_iso()
    try:
        with transaction(conn):
            user_id = store.insert_user(conn, email, auth_hash, salt, params.to_json(), b"", now)
            wrapped = crypto.wrap_dek(kek, dek, user_id)
            store.update_credentials(conn, user_id, auth_hash, salt, params.to_json(), wrapped, now)
    except sqlite3.IntegrityError as exc:
        raise ValidationError("Este e-mail já está cadastrado.") from exc
    return user_id


_DUMMY: dict[str, str] = {}


def _dummy_hash(params: crypto.KdfParams) -> str:
    key = params.to_json()
    if key not in _DUMMY:
        _DUMMY[key] = crypto.hash_password("dummy-password-for-timing", params)
    return _DUMMY[key]


def authenticate(conn: sqlite3.Connection, settings: Settings, email: str, password: str,
                 ip: str | None = None) -> tuple[sqlite3.Row, bytes]:
    email = (email or "").strip().lower()
    user = store.get_user_by_email(conn, email)
    if user is None:
        crypto.verify_password(_dummy_hash(params_of(settings)), password)  # equaliza o tempo
        raise AuthError("E-mail ou senha incorretos.")
    if user["locked_until"] and user["locked_until"] > now_iso():
        raise Locked("Conta bloqueada temporariamente por tentativas inválidas. Tente mais tarde.")
    if not crypto.verify_password(user["auth_hash"], password):
        failed = int(user["failed_logins"]) + 1
        locked_until = None
        if failed >= settings.lockout_threshold:
            locked_until, failed = now_iso(timedelta(minutes=settings.lockout_minutes)), 0
        store.set_login_state(conn, user["id"], failed, locked_until)
        audit(conn, settings, user["id"], "login_fail", ip)
        raise AuthError("E-mail ou senha incorretos.")
    params = crypto.KdfParams.from_json(user["kdf_params"])
    kek = crypto.derive_kek(password, user["kdf_salt"], params)
    try:
        dek = crypto.unwrap_dek(kek, user["wrapped_dek"], user["id"])
    except crypto.CryptoError as exc:
        raise AuthError("Não foi possível abrir o cofre.") from exc
    store.set_login_state(conn, user["id"], 0, None)
    if crypto.needs_rehash(user["auth_hash"], params_of(settings)):
        store.update_auth_hash(conn, user["id"], crypto.hash_password(password, params_of(settings)), now_iso())
    audit(conn, settings, user["id"], "login_ok", ip)
    return user, dek


def change_master_password(conn: sqlite3.Connection, settings: Settings, user_id: int, dek: bytes,
                           current: str, new: str, ip: str | None = None) -> None:
    user = store.get_user(conn, user_id)
    if user is None or not crypto.verify_password(user["auth_hash"], current):
        raise AuthError("Senha atual incorreta.")
    _check_master(new)
    params = params_of(settings)
    salt = crypto.new_salt()
    new_hash = crypto.hash_password(new, params)
    kek = crypto.derive_kek(new, salt, params)
    wrapped = crypto.wrap_dek(kek, dek, user_id)
    with transaction(conn):
        store.update_credentials(conn, user_id, new_hash, salt, params.to_json(), wrapped, now_iso())
        audit(conn, settings, user_id, "password_change", ip)


def delete_account(conn: sqlite3.Connection, user_id: int, password: str) -> None:
    user = store.get_user(conn, user_id)
    if user is None or not crypto.verify_password(user["auth_hash"], password):
        raise AuthError("Senha incorreta.")
    store.delete_user(conn, user_id)


# ------------------------------------------------------------------ itens
@dataclass
class ItemInput:
    name: str
    url: str
    username: str
    password: str
    notes: str


def read_item_form(form: Mapping[str, Any]) -> ItemInput:
    return ItemInput(
        name=(form.get("name") or "").strip(),
        url=(form.get("url") or "").strip(),
        username=form.get("username") or "",
        password=form.get("password") or "",
        notes=form.get("notes") or "",
    )


def validate_item(item: ItemInput, require_password: bool) -> None:
    if not item.name or len(item.name) > 255:
        raise ValidationError("O nome é obrigatório (até 255 caracteres).")
    if item.url:
        parts = urlsplit(item.url)
        if parts.scheme not in ("http", "https") or not parts.netloc or len(item.url) > 2048:
            raise ValidationError("A URL deve começar com http:// ou https://.")
    if len(item.username) > 255:
        raise ValidationError("O usuário deve ter até 255 caracteres.")
    if require_password and not item.password:
        raise ValidationError("A senha do item é obrigatória.")
    if len(item.password) > MAX_PASSWORD_LENGTH:
        raise ValidationError("A senha do item deve ter até 1024 caracteres.")
    if len(item.notes) > 10000:
        raise ValidationError("As notas devem ter até 10.000 caracteres.")


def _payload(item: ItemInput) -> dict[str, str]:
    return {"username": item.username, "password": item.password, "notes": item.notes}


def create_item(conn: sqlite3.Connection, settings: Settings, user_id: int, dek: bytes,
                item: ItemInput, ip: str | None = None, legacy_hash: str | None = None) -> str:
    validate_item(item, require_password=True)
    item_id = str(uuid.uuid4())
    blob = crypto.encrypt_payload(dek, _payload(item), user_id, item_id)
    with transaction(conn):
        store.insert_item(conn, item_id, user_id, item.name, item.url or None, blob, legacy_hash, now_iso())
        audit(conn, settings, user_id, "item_create", ip, item_id)
    return item_id


def _row_or_404(conn: sqlite3.Connection, user_id: int, item_id: str) -> sqlite3.Row:
    try:
        item_id = str(uuid.UUID(item_id))
    except ValueError as exc:
        raise NotFound("Item não encontrado.") from exc
    row = store.get_item(conn, user_id, item_id)
    if row is None:
        raise NotFound("Item não encontrado.")
    return row


def get_item_view(conn: sqlite3.Connection, user_id: int, dek: bytes, item_id: str) -> dict[str, Any]:
    """Dados do item SEM a senha."""
    row = _row_or_404(conn, user_id, item_id)
    payload = crypto.decrypt_payload(dek, row["payload_enc"], user_id, row["id"])
    return {"id": row["id"], "name": row["name"], "url": row["url"] or "",
            "username": payload.get("username", ""), "notes": payload.get("notes", ""),
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def reveal_password(conn: sqlite3.Connection, settings: Settings, user_id: int, dek: bytes,
                    item_id: str, ip: str | None = None) -> str:
    row = _row_or_404(conn, user_id, item_id)
    payload = crypto.decrypt_payload(dek, row["payload_enc"], user_id, row["id"])
    audit(conn, settings, user_id, "item_reveal", ip, row["id"])
    return str(payload.get("password", ""))


def update_item(conn: sqlite3.Connection, settings: Settings, user_id: int, dek: bytes, item_id: str,
                item: ItemInput, ip: str | None = None) -> None:
    row = _row_or_404(conn, user_id, item_id)
    validate_item(item, require_password=False)
    old = crypto.decrypt_payload(dek, row["payload_enc"], user_id, row["id"])
    if not item.password:
        item.password = str(old.get("password", ""))
    blob = crypto.encrypt_payload(dek, _payload(item), user_id, row["id"])
    with transaction(conn):
        store.update_item(conn, user_id, row["id"], item.name, item.url or None, blob, now_iso())
        audit(conn, settings, user_id, "item_update", ip, row["id"])


def delete_item(conn: sqlite3.Connection, settings: Settings, user_id: int, item_id: str,
                ip: str | None = None) -> None:
    row = _row_or_404(conn, user_id, item_id)
    with transaction(conn):
        store.soft_delete_item(conn, user_id, row["id"], now_iso())
        audit(conn, settings, user_id, "item_delete", ip, row["id"])


def purge_deleted(conn: sqlite3.Connection, settings: Settings) -> int:
    cutoff = now_iso(-timedelta(days=settings.trash_retention_days))
    return store.purge_deleted(conn, cutoff)


# ------------------------------------------------------------------ exportação
def export_vault(conn: sqlite3.Connection, settings: Settings, user_id: int, ip: str | None = None) -> dict[str, Any]:
    """Exporta o cofre já cifrado (nenhum segredo em texto puro)."""
    user = store.get_user(conn, user_id)
    if user is None:
        raise NotFound("Usuário não encontrado.")
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    data = {
        "format": "cofre-export", "version": 1, "email": user["email"],
        "kdf_params": user["kdf_params"], "kdf_salt": b64(user["kdf_salt"]),
        "wrapped_dek": b64(user["wrapped_dek"]), "exported_at": now_iso(),
        "items": [{"id": r["id"], "name": r["name"], "url": r["url"], "enc_version": r["enc_version"],
                   "payload_enc": b64(r["payload_enc"]), "created_at": r["created_at"],
                   "updated_at": r["updated_at"]} for r in store.export_items(conn, user_id)],
    }
    audit(conn, settings, user_id, "export", ip)
    return data
