"""Migrations versionadas com up/down e guarda contra migrations destrutivas sem backup.

Padrão expandir/contrair: toda migration nova deve ser compatível com a versão anterior do app.
Uma migration marcada `destructive=True` só roda se `backup_ok()` confirmar um backup recente.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Sequence

from cofre.db import transaction


class MigrationError(Exception):
    pass


@dataclass(frozen=True)
class Migration:
    id: str
    description: str
    up: tuple[str, ...]
    down: tuple[str, ...]
    destructive: bool = False


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        "M001",
        "cria users",
        up=(
            """CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                auth_hash TEXT NOT NULL,
                kdf_salt BLOB NOT NULL,
                kdf_params TEXT NOT NULL,
                wrapped_dek BLOB NOT NULL,
                failed_logins INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""",
        ),
        down=("DROP TABLE users",),
    ),
    Migration(
        "M002",
        "cria vault_items e índices",
        up=(
            """CREATE TABLE vault_items (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                url TEXT,
                payload_enc BLOB NOT NULL,
                enc_version INTEGER NOT NULL DEFAULT 1,
                legacy_hash TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                deleted_at TEXT
            )""",
            "CREATE INDEX ix_items_user_name ON vault_items(user_id, name)",
            "CREATE INDEX ix_items_user_updated ON vault_items(user_id, updated_at)",
            "CREATE UNIQUE INDEX ux_items_legacy ON vault_items(user_id, legacy_hash) "
            "WHERE legacy_hash IS NOT NULL",
        ),
        down=("DROP TABLE vault_items",),
    ),
    Migration(
        "M003",
        "cria audit_log",
        up=(
            """CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                event TEXT NOT NULL,
                item_id TEXT,
                ip_hash TEXT,
                ts TEXT NOT NULL
            )""",
            "CREATE INDEX ix_audit_user_ts ON audit_log(user_id, ts)",
        ),
        down=("DROP TABLE audit_log",),
    ),
)

_BOOKKEEPING = (
    "CREATE TABLE IF NOT EXISTS schema_migrations ("
    "id TEXT PRIMARY KEY, applied_at TEXT NOT NULL)"
)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def applied(conn: sqlite3.Connection) -> list[str]:
    conn.execute(_BOOKKEEPING)
    return [r["id"] for r in conn.execute("SELECT id FROM schema_migrations ORDER BY id")]


def upgrade(
    conn: sqlite3.Connection,
    backup_ok: Callable[[], bool] | None = None,
    migrations: Sequence[Migration] = MIGRATIONS,
) -> list[str]:
    done = set(applied(conn))
    ran: list[str] = []
    for mig in migrations:
        if mig.id in done:
            continue
        if mig.destructive and not (backup_ok and backup_ok()):
            raise MigrationError(
                f"{mig.id} é destrutiva e exige backup recente (menos de 10 min). Execute `flask backup`."
            )
        with transaction(conn):
            for stmt in mig.up:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (id, applied_at) VALUES (?, ?)", (mig.id, _now())
            )
        ran.append(mig.id)
    return ran


def downgrade(
    conn: sqlite3.Connection,
    steps: int = 1,
    backup_ok: Callable[[], bool] | None = None,
    migrations: Sequence[Migration] = MIGRATIONS,
) -> list[str]:
    """Desfaz as últimas migrations. Perde dados gravados nas tabelas removidas: exige backup."""
    if not (backup_ok and backup_ok()):
        raise MigrationError("downgrade exige backup recente (menos de 10 min).")
    by_id = {m.id: m for m in migrations}
    current = applied(conn)
    undone: list[str] = []
    for mig_id in reversed(current[-steps:] if steps > 0 else []):
        mig = by_id[mig_id]
        with transaction(conn):
            for stmt in mig.down:
                conn.execute(stmt)
            conn.execute("DELETE FROM schema_migrations WHERE id = ?", (mig_id,))
        undone.append(mig_id)
    return undone
