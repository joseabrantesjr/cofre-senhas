import re

import pytest

pytest.importorskip("flask")

from cofre.app import create_app  # noqa: E402

MASTER = "senha-mestra-bem-longa"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("COFRE_DATA_DIR", str(tmp_path))
    app = create_app({
        "db_path": tmp_path / "cofre.db", "backup_dir": tmp_path / "bk", "cookie_secure": False,
        "argon2_memory_kib": 64, "argon2_time_cost": 1, "login_rate_limit": 5,
    })
    app.config["TESTING"] = True
    return app.test_client()


def token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)


def setup_and_login(client):
    t = token(client, "/setup")
    r = client.post("/setup", data={"csrf_token": t, "email": "ana@example.com", "password": MASTER, "confirm": MASTER})
    assert r.status_code == 302
    t = token(client, "/login")
    r = client.post("/login", data={"csrf_token": t, "email": "ana@example.com", "password": MASTER})
    assert r.status_code == 302
    return token(client, "/")


def new_item(client, t, **over):
    data = {"csrf_token": t, "name": "GitHub", "url": "https://github.com", "username": "ana",
            "password": "SEGREDO-123-ABC", "notes": ""}
    data.update(over)
    r = client.post("/items/new", data=data)
    assert r.status_code == 302
    return r.headers["Location"].rsplit("/", 1)[-1]


def test_healthz_publico(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.get_json()["status"] == "ok"


def test_setup_so_uma_vez(client):
    setup_and_login(client)
    assert client.get("/setup").status_code == 404


def test_rotas_exigem_login(client):
    t = token(client, "/setup")
    client.post("/setup", data={"csrf_token": t, "email": "a@b.co", "password": MASTER, "confirm": MASTER})
    assert client.get("/").status_code == 302
    assert client.get("/audit").status_code == 302


def test_cookie_de_sessao_seguro(client):
    t = token(client, "/setup")
    client.post("/setup", data={"csrf_token": t, "email": "a@b.co", "password": MASTER, "confirm": MASTER})
    t = token(client, "/login")
    r = client.post("/login", data={"csrf_token": t, "email": "a@b.co", "password": MASTER})
    cookie = [c for c in r.headers.getlist("Set-Cookie") if c.startswith("sid=")][0]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_login_errado_401_e_rate_limit_429(client):
    t = token(client, "/setup")
    client.post("/setup", data={"csrf_token": t, "email": "a@b.co", "password": MASTER, "confirm": MASTER})
    t = token(client, "/login")
    bad = {"csrf_token": t, "email": "a@b.co", "password": "errada-errada-12"}
    codes = [client.post("/login", data=bad).status_code for _ in range(6)]
    assert codes[:4] == [401] * 4 and 429 in codes[4:]


def test_post_sem_csrf_400(client):
    t = setup_and_login(client)
    iid = new_item(client, t)
    assert client.post(f"/items/{iid}/delete", data={"confirm": "yes"}).status_code == 400


def test_fluxo_completo_sem_vazar_senha(client):
    t = setup_and_login(client)
    iid = new_item(client, t)
    assert "SEGREDO-123-ABC" not in client.get("/").get_data(as_text=True)
    assert "SEGREDO-123-ABC" not in client.get(f"/items/{iid}").get_data(as_text=True)
    r = client.post(f"/items/{iid}/reveal", headers={"X-CSRF-Token": t, "X-Requested-With": "fetch"})
    assert r.get_json()["password"] == "SEGREDO-123-ABC"
    assert r.headers["Cache-Control"] == "no-store"
    r = client.post(f"/items/{iid}/edit", data={"csrf_token": t, "name": "GitHub 2", "password": ""})
    assert r.status_code == 302
    r = client.post(f"/items/{iid}/reveal", headers={"X-CSRF-Token": t, "X-Requested-With": "fetch"})
    assert r.get_json()["password"] == "SEGREDO-123-ABC"
    r = client.post(f"/items/{iid}/delete", data={"csrf_token": t})
    assert r.status_code == 302
    r = client.post(f"/items/{iid}/delete", data={"csrf_token": t, "confirm": "yes"})
    assert r.status_code == 302
    assert client.get(f"/items/{iid}").status_code == 404


def test_item_inexistente_e_uuid_invalido(client):
    setup_and_login(client)
    assert client.get("/items/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/items/nao-e-uuid").status_code == 404


def test_cabecalhos_de_seguranca(client):
    r = client.get("/healthz")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_gerador(client):
    t = setup_and_login(client)
    h = {"X-CSRF-Token": t, "X-Requested-With": "fetch"}
    r = client.post("/tools/generate", json={"length": 24, "classes": ["lower", "digits"]}, headers=h)
    assert r.status_code == 200 and len(r.get_json()["password"]) == 24
    assert client.post("/tools/generate", json={"length": 4}, headers=h).status_code == 422


def test_exportacao_cifrada(client):
    t = setup_and_login(client)
    new_item(client, t)
    body = client.get("/account/export").get_data(as_text=True)
    assert "SEGREDO-123-ABC" not in body and MASTER not in body
