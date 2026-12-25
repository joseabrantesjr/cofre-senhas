"""Configuração a partir de variáveis de ambiente. Segredos são gerados localmente no primeiro start."""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any, Mapping

from cofre._version import __version__


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw else default


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    db_path: Path
    backup_dir: Path
    secret_key: str
    audit_key: bytes
    cookie_secure: bool = True
    trust_proxy: bool = False
    session_idle_minutes: int = 15
    session_absolute_hours: int = 8
    argon2_memory_kib: int = 65536
    argon2_time_cost: int = 3
    argon2_parallelism: int = 1
    login_rate_limit: int = 5
    login_rate_window_seconds: int = 60
    lockout_threshold: int = 5
    lockout_minutes: int = 15
    trash_retention_days: int = 30
    version: str = __version__


def load_or_create_secrets(data_dir: Path) -> tuple[str, bytes]:
    """Lê (ou cria com permissão 0600) FLASK_SECRET_KEY e AUDIT_HMAC_KEY em data_dir/secrets.json."""
    env_secret = os.environ.get("FLASK_SECRET_KEY")
    env_audit = os.environ.get("AUDIT_HMAC_KEY")
    if env_secret and env_audit:
        return env_secret, env_audit.encode()
    path = data_dir / "secrets.json"
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    else:
        data = {
            "flask_secret_key": secrets.token_urlsafe(48),
            "audit_hmac_key": secrets.token_urlsafe(48),
        }
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    return (env_secret or data["flask_secret_key"]), (env_audit or data["audit_hmac_key"]).encode()


def load_settings(overrides: Mapping[str, Any] | None = None) -> Settings:
    data_dir = Path(os.environ.get("COFRE_DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    secret_key, audit_key = load_or_create_secrets(data_dir)
    base = Settings(
        data_dir=data_dir,
        db_path=Path(os.environ.get("DATABASE_PATH", str(data_dir / "cofre.db"))),
        backup_dir=Path(os.environ.get("BACKUP_DIR", str(data_dir / "backups"))),
        secret_key=secret_key,
        audit_key=audit_key,
        cookie_secure=_env_bool("COOKIE_SECURE", True),
        trust_proxy=_env_bool("TRUST_PROXY", False),
        session_idle_minutes=_env_int("SESSION_IDLE_MINUTES", 15),
        session_absolute_hours=_env_int("SESSION_ABSOLUTE_HOURS", 8),
        argon2_memory_kib=_env_int("ARGON2_MEMORY_KIB", 65536),
        argon2_time_cost=_env_int("ARGON2_TIME_COST", 3),
        argon2_parallelism=_env_int("ARGON2_PARALLELISM", 1),
        login_rate_limit=_env_int("LOGIN_RATE_LIMIT", 5),
    )
    if overrides:
        allowed = {f.name for f in fields(Settings)}
        unknown = set(overrides) - allowed
        if unknown:
            raise ValueError(f"Configuração desconhecida: {sorted(unknown)}")
        base = replace(base, **dict(overrides))
    return base
