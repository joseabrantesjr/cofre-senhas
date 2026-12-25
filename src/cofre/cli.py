"""Comandos de linha de comando: flask --app cofre <comando>."""
from __future__ import annotations

import os
from pathlib import Path

import click
from flask import Flask, current_app

from cofre import backup, crypto, db, legacy, migrations, service


def _ctx():
    return current_app.extensions["cofre"].settings


def _backup_passphrase() -> str:
    if os.environ.get("BACKUP_PASSPHRASE"):
        return os.environ["BACKUP_PASSPHRASE"]
    file_ = os.environ.get("BACKUP_PASSPHRASE_FILE")
    if file_:
        return Path(file_).read_text(encoding="utf-8").strip()
    return click.prompt("Senha de backup", hide_input=True, confirmation_prompt=False)


def register(app: Flask) -> None:
    @app.cli.command("create-user")
    @click.option("--email", prompt=True)
    @click.option("--password", prompt="Senha mestra", hide_input=True, confirmation_prompt=True)
    def create_user(email: str, password: str) -> None:
        """Cria um usuário adicional (o primeiro é criado pela tela /setup)."""
        conn = db.connect(_ctx().db_path)
        try:
            uid = service.register_user(conn, _ctx(), email, password)
        except service.ServiceError as exc:
            raise click.ClickException(str(exc)) from exc
        finally:
            conn.close()
        click.echo(f"Usuário criado (id {uid}).")

    @app.cli.command("import-legacy")
    @click.option("--db", "legacy_db", required=True, type=click.Path(exists=True, dir_okay=False))
    @click.option("--email", prompt=True)
    @click.option("--password", prompt="Senha mestra", hide_input=True)
    @click.option("--table", default="password", show_default=True)
    def import_legacy_cmd(legacy_db: str, email: str, password: str, table: str) -> None:
        """Importa o banco da v1. A chave Fernet legada vem de LEGACY_FERNET_KEY ou de prompt oculto."""
        key = os.environ.get("LEGACY_FERNET_KEY") or click.prompt("Chave Fernet da v1", hide_input=True)
        conn = db.connect(_ctx().db_path)
        try:
            user, dek = service.authenticate(conn, _ctx(), email, password)
            report = legacy.import_legacy(conn, _ctx(), user["id"], dek, legacy_db, key, table)
        except service.ServiceError as exc:
            raise click.ClickException(str(exc)) from exc
        finally:
            conn.close()
        click.echo(f"Importados: {report.ok} | já existentes: {report.skipped} | falhas: {report.failed}")
        for err in report.errors:
            click.echo(f"  - {err}")
        click.echo("ATENÇÃO: a chave da v1 vazou. Troque as senhas reais dos serviços importados e destrua a chave.")
        if report.failed:
            raise click.exceptions.Exit(1)

    @app.cli.command("backup")
    def backup_cmd() -> None:
        """Gera backup cifrado em BACKUP_DIR (senha em BACKUP_PASSPHRASE, BACKUP_PASSPHRASE_FILE ou prompt)."""
        s = _ctx()
        try:
            out = backup.create_backup(s.db_path, s.backup_dir, _backup_passphrase(),
                                       crypto.KdfParams(s.argon2_memory_kib, s.argon2_time_cost, s.argon2_parallelism))
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Backup criado: {out}")

    @app.cli.command("restore")
    @click.argument("backup_file", type=click.Path(exists=True, dir_okay=False))
    @click.option("--yes", is_flag=True, help="Confirma a sobrescrita do banco atual.")
    def restore_cmd(backup_file: str, yes: bool) -> None:
        """Restaura um backup sobre o banco atual. Pare o aplicativo antes."""
        s = _ctx()
        if not yes:
            click.confirm(f"Isto SOBRESCREVE {s.db_path}. Continuar?", abort=True)
        try:
            backup.restore_backup(backup_file, _backup_passphrase(), s.db_path)
        except crypto.CryptoError as exc:
            raise click.ClickException(f"Falha ao restaurar: {exc}") from exc
        click.echo("Backup restaurado. Reinicie o aplicativo.")

    @app.cli.command("purge-deleted")
    def purge_cmd() -> None:
        """Remove definitivamente itens da lixeira com mais de 30 dias."""
        conn = db.connect(_ctx().db_path)
        try:
            click.echo(f"Removidos: {service.purge_deleted(conn, _ctx())}")
        finally:
            conn.close()

    @app.cli.command("db-status")
    def status_cmd() -> None:
        """Lista as migrations aplicadas."""
        conn = db.connect(_ctx().db_path)
        try:
            click.echo(", ".join(migrations.applied(conn)) or "nenhuma")
        finally:
            conn.close()

    @app.cli.command("db-downgrade")
    @click.option("--steps", default=1, show_default=True)
    def downgrade_cmd(steps: int) -> None:
        """Desfaz migrations (perde dados das tabelas removidas). Exige backup com menos de 10 min."""
        s = _ctx()
        conn = db.connect(s.db_path)
        try:
            undone = migrations.downgrade(conn, steps, backup_ok=lambda: backup.has_recent_backup(s.backup_dir))
        except migrations.MigrationError as exc:
            raise click.ClickException(str(exc)) from exc
        finally:
            conn.close()
        click.echo("Revertidas: " + (", ".join(undone) or "nenhuma"))
