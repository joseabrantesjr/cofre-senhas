import pytest

from cofre import service, store

MASTER = "senha-mestra-bem-longa"


def _user(conn, settings, email="ana@example.com"):
    uid = service.register_user(conn, settings, email, MASTER)
    user, dek = service.authenticate(conn, settings, email, MASTER)
    assert user["id"] == uid
    return uid, dek


def _item(**kw):
    base = dict(name="GitHub", url="https://github.com", username="ana", password="S3gredo!123", notes="n")
    base.update(kw)
    return service.ItemInput(**base)


def test_registro_valida_email_e_senha(conn, settings):
    with pytest.raises(service.ValidationError):
        service.register_user(conn, settings, "invalido", MASTER)
    with pytest.raises(service.ValidationError):
        service.register_user(conn, settings, "a@b.co", "curta")


def test_email_duplicado(conn, settings):
    service.register_user(conn, settings, "a@b.co", MASTER)
    with pytest.raises(service.ValidationError):
        service.register_user(conn, settings, "A@B.co", MASTER)


def test_login_correto_e_incorreto(conn, settings):
    _user(conn, settings)
    with pytest.raises(service.AuthError):
        service.authenticate(conn, settings, "ana@example.com", "errada-errada-12")
    with pytest.raises(service.AuthError):
        service.authenticate(conn, settings, "naoexiste@example.com", MASTER)


def test_bloqueio_apos_cinco_falhas(conn, settings):
    _user(conn, settings)
    for _ in range(5):
        with pytest.raises(service.AuthError):
            service.authenticate(conn, settings, "ana@example.com", "errada-errada-12")
    with pytest.raises(service.Locked):
        service.authenticate(conn, settings, "ana@example.com", MASTER)


def test_item_cifrado_no_banco(conn, settings):
    uid, dek = _user(conn, settings)
    item_id = service.create_item(conn, settings, uid, dek, _item(password="TEXTO-SECRETO-XYZ"))
    row = store.get_item(conn, uid, item_id)
    assert b"TEXTO-SECRETO-XYZ" not in bytes(row["payload_enc"])
    dump = b"".join(bytes(r[0]) for r in conn.execute("SELECT payload_enc FROM vault_items"))
    assert b"TEXTO-SECRETO-XYZ" not in dump
    assert "password" not in service.get_item_view(conn, uid, dek, item_id)
    assert service.reveal_password(conn, settings, uid, dek, item_id) == "TEXTO-SECRETO-XYZ"


def test_idor_item_de_outro_usuario(conn, settings):
    uid, dek = _user(conn, settings)
    other = service.register_user(conn, settings, "bia@example.com", MASTER)
    item_id = service.create_item(conn, settings, uid, dek, _item())
    with pytest.raises(service.NotFound):
        service.get_item_view(conn, other, dek, item_id)
    with pytest.raises(service.NotFound):
        service.reveal_password(conn, settings, other, dek, item_id)
    with pytest.raises(service.NotFound):
        service.get_item_view(conn, uid, dek, "../../etc/passwd")


def test_busca_e_listagem(conn, settings):
    uid, dek = _user(conn, settings)
    service.create_item(conn, settings, uid, dek, _item(name="Banco 100%"))
    service.create_item(conn, settings, uid, dek, _item(name="Email", url=""))
    assert [r["name"] for r in store.list_items(conn, uid, "100%")] == ["Banco 100%"]
    assert len(store.list_items(conn, uid, "%")) == 1
    assert len(store.list_items(conn, uid)) == 2


def test_editar_mantem_senha_quando_vazia(conn, settings):
    uid, dek = _user(conn, settings)
    iid = service.create_item(conn, settings, uid, dek, _item(password="original-123"))
    service.update_item(conn, settings, uid, dek, iid, _item(name="Novo", password=""))
    assert service.reveal_password(conn, settings, uid, dek, iid) == "original-123"
    assert service.get_item_view(conn, uid, dek, iid)["name"] == "Novo"
    service.update_item(conn, settings, uid, dek, iid, _item(password="trocada-456"))
    assert service.reveal_password(conn, settings, uid, dek, iid) == "trocada-456"


def test_excluir_e_purgar(conn, settings):
    uid, dek = _user(conn, settings)
    iid = service.create_item(conn, settings, uid, dek, _item())
    service.delete_item(conn, settings, uid, iid)
    with pytest.raises(service.NotFound):
        service.get_item_view(conn, uid, dek, iid)
    assert service.purge_deleted(conn, settings) == 0
    conn.execute("UPDATE vault_items SET deleted_at = '2000-01-01T00:00:00Z'")
    assert service.purge_deleted(conn, settings) == 1


def test_validacao_de_item(conn, settings):
    uid, dek = _user(conn, settings)
    for bad in (_item(name=""), _item(url="javascript:alert(1)"), _item(password=""), _item(notes="x" * 10001)):
        with pytest.raises(service.ValidationError):
            service.create_item(conn, settings, uid, dek, bad)


def test_auditoria_sem_ip_em_texto_puro(conn, settings):
    uid, dek = _user(conn, settings)
    iid = service.create_item(conn, settings, uid, dek, _item(), ip="203.0.113.9")
    service.reveal_password(conn, settings, uid, dek, iid, ip="203.0.113.9")
    events = store.list_audit(conn, uid)
    assert "item_reveal" in [e["event"] for e in events]
    assert all("203.0.113.9" not in (e["ip_hash"] or "") for e in events)
    assert any(e["ip_hash"] and len(e["ip_hash"]) == 64 for e in events)


def test_troca_de_senha_mestra(conn, settings):
    uid, dek = _user(conn, settings)
    iid = service.create_item(conn, settings, uid, dek, _item(password="mantida-789"))
    with pytest.raises(service.AuthError):
        service.change_master_password(conn, settings, uid, dek, "errada-errada-12", "nova-senha-mestra-1")
    service.change_master_password(conn, settings, uid, dek, MASTER, "nova-senha-mestra-1")
    with pytest.raises(service.AuthError):
        service.authenticate(conn, settings, "ana@example.com", MASTER)
    user, dek2 = service.authenticate(conn, settings, "ana@example.com", "nova-senha-mestra-1")
    assert service.reveal_password(conn, settings, user["id"], dek2, iid) == "mantida-789"


def test_exportacao_sem_segredos_em_texto_puro(conn, settings):
    uid, dek = _user(conn, settings)
    service.create_item(conn, settings, uid, dek, _item(password="NAO-PODE-APARECER"))
    import json
    dump = json.dumps(service.export_vault(conn, settings, uid))
    assert "NAO-PODE-APARECER" not in dump and MASTER not in dump


def test_exclusao_de_conta_remove_tudo(conn, settings):
    uid, dek = _user(conn, settings)
    service.create_item(conn, settings, uid, dek, _item())
    with pytest.raises(service.AuthError):
        service.delete_account(conn, uid, "errada-errada-12")
    service.delete_account(conn, uid, MASTER)
    for table in ("users", "vault_items", "audit_log"):
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
