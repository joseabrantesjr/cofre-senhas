"""Fábrica da aplicação Flask."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from flask import Flask
from flask.json.provider import DefaultJSONProvider
from werkzeug.middleware.proxy_fix import ProxyFix

from cofre import backup, db, logsetup, migrations
from cofre.config import Settings, load_settings
from cofre.ratelimit import RateLimiter
from cofre.sessions import SessionStore


@dataclass
class Context:
    settings: Settings
    sessions: SessionStore
    limiter: RateLimiter


def create_app(overrides: Mapping[str, Any] | None = None) -> Flask:
    settings = load_settings(overrides)
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings.secret_key,
        SESSION_COOKIE_NAME="cofre_session",
        SESSION_COOKIE_SECURE=settings.cookie_secure,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=256 * 1024,
    )
    if settings.trust_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[method-assign]
    app.extensions["cofre"] = Context(
        settings=settings,
        sessions=SessionStore(settings.session_idle_minutes * 60, settings.session_absolute_hours * 3600),
        limiter=RateLimiter(settings.login_rate_limit, settings.login_rate_window_seconds),
    )
    if isinstance(app.json, DefaultJSONProvider):
        app.json.ensure_ascii = False
    logsetup.configure(app.logger)

    conn = db.connect(settings.db_path)
    try:
        migrations.upgrade(conn, backup_ok=lambda: backup.has_recent_backup(settings.backup_dir))
    finally:
        conn.close()

    from cofre import cli, web

    web.register(app)
    cli.register(app)
    return app
