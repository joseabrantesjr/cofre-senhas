import sqlite3

import pytest

from cofre import db, migrations


def _tables(conn):
    return {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def test_upgrade_cria_tres_tabelas_e_quatro_indices():
    conn = db.connect(":memory:")
    assert migrations.upgrade(conn) == ["M001", "M002", "M003"]
    assert {"users", "vault_items", "audit_log"} <= _tables(conn)
    idx = {r["name"] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'ix_%' OR name LIKE 'ux_%'")}
    assert idx == {"ix_items_user_name", "ix_items_user_updated", "ux_items_legacy", "ix_audit_user_ts"}


def test_upgrade_idempotente():
    conn = db.connect(":memory:")
    migrations.upgrade(conn)
    assert migrations.upgrade(conn) == []


def test_downgrade_exige_backup():
    conn = db.connect(":memory:")
    migrations.upgrade(conn)
    with pytest.raises(migrations.MigrationError):
        migrations.downgrade(conn, 1)
    assert migrations.downgrade(conn, 1, backup_ok=lambda: True) == ["M003"]
    assert "audit_log" not in _tables(conn)


def test_migration_destrutiva_recusa_sem_backup():
    conn = db.connect(":memory:")
    migrations.upgrade(conn)
    destrutiva = migrations.Migration("M900", "remove algo", up=("DROP TABLE audit_log",),
                                      down=(), destructive=True)
    allm = migrations.MIGRATIONS + (destrutiva,)
    with pytest.raises(migrations.MigrationError):
        migrations.upgrade(conn, backup_ok=lambda: False, migrations=allm)
    assert "audit_log" in _tables(conn)
    assert migrations.upgrade(conn, backup_ok=lambda: True, migrations=allm) == ["M900"]
    assert "audit_log" not in _tables(conn)


def test_falha_em_migration_faz_rollback():
    conn = db.connect(":memory:")
    ruim = migrations.Migration("M001", "ruim", up=("CREATE TABLE t(a)", "COMANDO INVALIDO"), down=())
    with pytest.raises(sqlite3.OperationalError):
        migrations.upgrade(conn, migrations=(ruim,))
    assert "t" not in _tables(conn)
    assert migrations.applied(conn) == []
