import sqlite3

import pytest
from cryptography.fernet import Fernet

from cofre import backup, crypto, legacy, service

MASTER = "senha-mestra-bem-longa"


def _legacy_db(path, key, rows):
    f = Fernet(key)
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE password (id INTEGER PRIMARY KEY, name TEXT, username TEXT, encrypted_password TEXT)")
    for i, (name, user, pw) in enumerate(rows, 1):
        c.execute("INSERT INTO password VALUES (?,?,?,?)", (i, name, user, f.encrypt(pw.encode()).decode()))
    c.commit()
    c.close()


def _setup(conn, settings):
    uid = service.register_user(conn, settings, "ana@example.com", MASTER)
    _, dek = service.authenticate(conn, settings, "ana@example.com", MASTER)
    return uid, dek


def test_importacao_legada_e_idempotente(conn, settings, tmp_path):
    key = Fernet.generate_key().decode()
    _legacy_db(tmp_path / "v1.db", key, [("Gmail", "ana", "pw-um"), ("Banco", "ana2", "pw-dois")])
    uid, dek = _setup(conn, settings)
    rep = legacy.import_legacy(conn, settings, uid, dek, tmp_path / "v1.db", key)
    assert (rep.ok, rep.failed, rep.skipped) == (2, 0, 0)
    rep2 = legacy.import_legacy(conn, settings, uid, dek, tmp_path / "v1.db", key)
    assert (rep2.ok, rep2.skipped) == (0, 2)
    names = {r["name"] for r in conn.execute("SELECT name FROM vault_items")}
    assert names == {"Gmail", "Banco"}


def test_importacao_com_chave_errada_nao_grava(conn, settings, tmp_path):
    key = Fernet.generate_key().decode()
    _legacy_db(tmp_path / "v1.db", key, [("Gmail", "ana", "pw-um")])
    uid, dek = _setup(conn, settings)
    rep = legacy.import_legacy(conn, settings, uid, dek, tmp_path / "v1.db", Fernet.generate_key().decode())
    assert (rep.ok, rep.failed) == (0, 1)
    assert conn.execute("SELECT COUNT(*) FROM vault_items").fetchone()[0] == 0


def test_importacao_rejeita_tabela_suspeita(conn, settings, tmp_path):
    uid, dek = _setup(conn, settings)
    with pytest.raises(service.ValidationError):
        legacy.import_legacy(conn, settings, uid, dek, tmp_path / "x.db", Fernet.generate_key().decode(),
                             table='password"; DROP TABLE users; --')


def test_backup_restauracao_e_cifragem(conn, settings, tmp_path):
    uid, dek = _setup(conn, settings)
    service.create_item(conn, settings, uid, dek,
                        service.ItemInput("Site", "", "ana", "SEGREDO-DO-ITEM", ""))
    fast = crypto.KdfParams(64, 1, 1)
    out = backup.create_backup(settings.db_path, tmp_path / "bk", "senha-de-backup-123", fast)
    assert backup.has_recent_backup(tmp_path / "bk")
    assert b"ana@example.com" not in out.read_bytes()
    restored = tmp_path / "restaurado.db"
    backup.restore_backup(out, "senha-de-backup-123", restored)
    c = sqlite3.connect(restored)
    assert c.execute("SELECT COUNT(*) FROM vault_items").fetchone()[0] == 1
    c.close()
    with pytest.raises(crypto.CryptoError):
        backup.restore_backup(out, "senha-errada-errada", tmp_path / "x.db")


def test_backup_retencao_e_senha_curta(settings, conn, tmp_path):
    with pytest.raises(ValueError):
        backup.create_backup(settings.db_path, tmp_path / "bk", "curta")
    fast = crypto.KdfParams(64, 1, 1)
    for _ in range(4):
        backup.create_backup(settings.db_path, tmp_path / "bk", "senha-de-backup-123", fast, keep=2)
    assert len(list((tmp_path / "bk").glob("cofre-*.bak"))) == 2
