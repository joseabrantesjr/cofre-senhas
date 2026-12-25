"""Backup local cifrado (AES-256-GCM, chave derivada da senha de backup com Argon2id)."""
from __future__ import annotations

import sqlite3
import struct
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from cofre import crypto

MAGIC = b"COFREBK1"
AAD = b"cofre-backup:v1"
_HEADER = struct.Struct(">III")  # memory_kib, time_cost, parallelism


def _min_passphrase(passphrase: str) -> None:
    if len(passphrase) < 12:
        raise ValueError("A senha de backup deve ter pelo menos 12 caracteres.")


def create_backup(db_path: str | Path, backup_dir: str | Path, passphrase: str,
                  params: crypto.KdfParams | None = None, keep: int = 30) -> Path:
    _min_passphrase(passphrase)
    params = params or crypto.KdfParams()
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        snap = Path(tmp) / "snapshot.db"
        src = sqlite3.connect(str(db_path))
        dst = sqlite3.connect(str(snap))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        raw = snap.read_bytes()
    salt = crypto.new_salt()
    key = crypto.derive_kek(passphrase, salt, params)
    blob = MAGIC + _HEADER.pack(params.memory_kib, params.time_cost, params.parallelism) + salt \
        + crypto.seal(key, raw, AAD)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    out = backup_dir / f"cofre-{stamp}.bak"
    out.write_bytes(blob)
    out.chmod(0o600)
    for old in sorted(backup_dir.glob("cofre-*.bak"))[:-keep]:
        old.unlink()
    return out


def restore_backup(backup_file: str | Path, passphrase: str, target_db: str | Path) -> None:
    blob = Path(backup_file).read_bytes()
    head = len(MAGIC) + _HEADER.size
    if not blob.startswith(MAGIC) or len(blob) < head + crypto.SALT_SIZE:
        raise crypto.CryptoError("arquivo de backup inválido")
    mem, tcost, par = _HEADER.unpack(blob[len(MAGIC):head])
    salt = blob[head:head + crypto.SALT_SIZE]
    key = crypto.derive_kek(passphrase, salt, crypto.KdfParams(mem, tcost, par))
    raw = crypto.unseal(key, blob[head + crypto.SALT_SIZE:], AAD)
    target = Path(target_db)
    tmp = target.with_suffix(target.suffix + ".restoring")
    tmp.write_bytes(raw)
    for suffix in ("-wal", "-shm"):
        Path(str(target) + suffix).unlink(missing_ok=True)
    tmp.replace(target)


def has_recent_backup(backup_dir: str | Path, max_age_seconds: int = 600) -> bool:
    d = Path(backup_dir)
    if not d.exists():
        return False
    now = time.time()
    return any(now - f.stat().st_mtime <= max_age_seconds for f in d.glob("cofre-*.bak"))
