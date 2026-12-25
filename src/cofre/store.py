"""Repositórios SQL parametrizados (sem concatenação de entrada do usuário)."""
from __future__ import annotations

import sqlite3
from typing import Any


def _like(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


# ---------- users ----------
def count_users(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"])


def insert_user(conn: sqlite3.Connection, email: str, auth_hash: str, kdf_salt: bytes,
                kdf_params: str, wrapped_dek: bytes, now: str) -> int:
    cur = conn.execute(
        "INSERT INTO users (email, auth_hash, kdf_salt, kdf_params, wrapped_dek, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (email, auth_hash, kdf_salt, kdf_params, wrapped_dek, now, now),
    )
    if cur.lastrowid is None:
        raise RuntimeError("insert não retornou id")
    return cur.lastrowid


def get_user_by_email(conn: sqlite3.Connection, email: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def get_user(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def update_credentials(conn: sqlite3.Connection, user_id: int, auth_hash: str, kdf_salt: bytes,
                       kdf_params: str, wrapped_dek: bytes, now: str) -> None:
    conn.execute(
        "UPDATE users SET auth_hash = ?, kdf_salt = ?, kdf_params = ?, wrapped_dek = ?, updated_at = ?"
        " WHERE id = ?",
        (auth_hash, kdf_salt, kdf_params, wrapped_dek, now, user_id),
    )


def update_auth_hash(conn: sqlite3.Connection, user_id: int, auth_hash: str, now: str) -> None:
    conn.execute("UPDATE users SET auth_hash = ?, updated_at = ? WHERE id = ?", (auth_hash, now, user_id))


def set_login_state(conn: sqlite3.Connection, user_id: int, failed: int, locked_until: str | None) -> None:
    conn.execute(
        "UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?", (failed, locked_until, user_id)
    )


def delete_user(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


# ---------- items ----------
def insert_item(conn: sqlite3.Connection, item_id: str, user_id: int, name: str, url: str | None,
                payload_enc: bytes, legacy_hash: str | None, now: str) -> None:
    conn.execute(
        "INSERT INTO vault_items (id, user_id, name, url, payload_enc, legacy_hash, created_at, updated_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (item_id, user_id, name, url, payload_enc, legacy_hash, now, now),
    )


def get_item(conn: sqlite3.Connection, user_id: int, item_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM vault_items WHERE id = ? AND user_id = ? AND deleted_at IS NULL", (item_id, user_id)
    ).fetchone()


def list_items(conn: sqlite3.Connection, user_id: int, q: str | None = None) -> list[sqlite3.Row]:
    sql = ("SELECT id, name, url, updated_at FROM vault_items "
           "WHERE user_id = ? AND deleted_at IS NULL")
    args: list[Any] = [user_id]
    if q:
        sql += " AND (name LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')"
        args += [_like(q), _like(q)]
    sql += " ORDER BY name COLLATE NOCASE LIMIT 1000"
    return list(conn.execute(sql, args))


def update_item(conn: sqlite3.Connection, user_id: int, item_id: str, name: str, url: str | None,
                payload_enc: bytes, now: str) -> bool:
    cur = conn.execute(
        "UPDATE vault_items SET name = ?, url = ?, payload_enc = ?, updated_at = ?"
        " WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (name, url, payload_enc, now, item_id, user_id),
    )
    return cur.rowcount == 1


def soft_delete_item(conn: sqlite3.Connection, user_id: int, item_id: str, now: str) -> bool:
    cur = conn.execute(
        "UPDATE vault_items SET deleted_at = ?, updated_at = ?"
        " WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (now, now, item_id, user_id),
    )
    return cur.rowcount == 1


def purge_deleted(conn: sqlite3.Connection, older_than: str) -> int:
    cur = conn.execute(
        "DELETE FROM vault_items WHERE deleted_at IS NOT NULL AND deleted_at < ?", (older_than,)
    )
    return cur.rowcount


def export_items(conn: sqlite3.Connection, user_id: int) -> list[sqlite3.Row]:
    return list(conn.execute(
        "SELECT id, name, url, payload_enc, enc_version, created_at, updated_at FROM vault_items"
        " WHERE user_id = ? AND deleted_at IS NULL ORDER BY created_at", (user_id,)))


# ---------- audit ----------
def add_audit(conn: sqlite3.Connection, user_id: int, event: str, item_id: str | None,
              ip_hash: str | None, ts: str) -> None:
    conn.execute(
        "INSERT INTO audit_log (user_id, event, item_id, ip_hash, ts) VALUES (?, ?, ?, ?, ?)",
        (user_id, event, item_id, ip_hash, ts),
    )


def list_audit(conn: sqlite3.Connection, user_id: int, limit: int = 100) -> list[sqlite3.Row]:
    return list(conn.execute(
        "SELECT event, item_id, ip_hash, ts FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT ?",
        (user_id, limit)))
