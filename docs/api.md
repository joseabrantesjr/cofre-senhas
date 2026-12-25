# Rotas

| Rota | Auth | Resposta |
|---|---|---|
| GET /healthz | não | 200 `{"status":"ok","version":"2.0.0"}` |
| GET, POST /setup | não (404 se já existe usuário) | 302 /login |
| GET, POST /login | não | 302 / · 401 · 429 |
| POST /logout | sim | 302 /login |
| GET / (`?q=`) | sim | lista sem segredos |
| GET, POST /items/new | sim | 302 /items/<uuid> |
| GET /items/<uuid> | sim | detalhe sem senha · 404 |
| POST /items/<uuid>/reveal | sim | 200 `{"password": "..."}` com `Cache-Control: no-store` |
| GET, POST /items/<uuid>/edit | sim | 302 |
| POST /items/<uuid>/delete (`confirm=yes`) | sim | 302 (lixeira 30 dias) |
| POST /tools/generate | sim | 200 `{"password": "..."}` · 422 |
| GET /audit | sim | últimos 100 eventos |
| GET /account · POST /account/password · GET /account/export · POST /account/delete | sim | conta |
| GET /privacy | não | texto de privacidade |

Todo POST exige token CSRF (campo `csrf_token` ou cabeçalho `X-CSRF-Token`). Erros JSON (requisições com `X-Requested-With: fetch`): `{"error":{"code","message"}}`.
