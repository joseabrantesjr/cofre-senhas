"""Importador dos dados da v1 (flask.password.manager).

A chave Fernet da v1 vazou no histórico público: trate TODAS as senhas importadas como comprometidas
e troque-as nos serviços reais depois da importação.
"""
from __future__ import annotations

import hashlib
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from cofre import service
from cofre.config import Settings

_QUERIES = {
    "password": "SELECT id, name, username, encrypted_password FROM password",  # nosec B105
    "passwords": "SELECT id, name, username, encrypted_password FROM passwords",  # nosec B105
}


@dataclass
class ImportReport:
    ok: int = 0
    skipped: int = 0
    failed: int = 0
    errors: list[str] = field(default_factory=list)


def import_legacy(conn: sqlite3.Connection, settings: Settings, user_id: int, dek: bytes,
                  legacy_db: str | Path, fernet_key: str, table: str = "password") -> ImportReport:
    query = _QUERIES.get(table)
    if query is None:
        raise service.ValidationError("Tabela legada não suportada (use 'password').")
    try:
        fernet = Fernet(fernet_key.encode())
    except (ValueError, TypeError) as exc:
        raise service.ValidationError("Chave Fernet legada inválida.") from exc
    src = sqlite3.connect(Path(legacy_db).resolve().as_uri() + "?mode=ro", uri=True)
    src.row_factory = sqlite3.Row
    report = ImportReport()
    try:
        rows = src.execute(query).fetchall()
    finally:
        src.close()
    existing = {r["legacy_hash"] for r in conn.execute(
        "SELECT legacy_hash FROM vault_items WHERE user_id = ? AND legacy_hash IS NOT NULL", (user_id,))}
    for row in rows:
        digest = hashlib.sha256(
            f"{row['id']}|{row['name']}|{row['username']}|{row['encrypted_password']}".encode()
        ).hexdigest()
        if digest in existing:
            report.skipped += 1
            continue
        try:
            plain = fernet.decrypt(str(row["encrypted_password"]).encode()).decode()
            item = service.ItemInput(name=str(row["name"]), url="", username=str(row["username"] or ""),
                                     password=plain, notes="Importado da v1.")
            service.create_item(conn, settings, user_id, dek, item, legacy_hash=digest)
            report.ok += 1
        except (InvalidToken, service.ServiceError, UnicodeDecodeError) as exc:
            report.failed += 1
            report.errors.append(f"id {row['id']}: {type(exc).__name__}")
    return report
