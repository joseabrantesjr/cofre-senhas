# Arquitetura

```mermaid
graph TD
  U[Navegador] -->|HTTPS 127.0.0.1:8443| C[Caddy tls internal]
  C --> G[Gunicorn 1 worker + Flask]
  G --> S[(Sessões em memória)]
  G --> K[crypto.py]
  G --> DB[(SQLite WAL /data/cofre.db)]
  CLI[flask backup] --> DB
  CLI --> BK[(/backups, AES-256-GCM)]
```

Camadas: `web.py` (HTTP) → `service.py` (regras) → `store.py` (SQL) → `db.py`. `crypto.py`, `sessions.py`, `ratelimit.py`, `generator.py`, `backup.py`, `legacy.py` são módulos puros, testáveis sem Flask.

Decisões: Jinja2 server-rendered (menos superfície), SQLite (1 instância), sessão em memória (DEK nunca em disco), importação por CLI local (a chave legada não trafega por upload).
