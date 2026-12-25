# Desvios em relação ao Guia Mestre

| Guia | Implementação | Motivo |
|---|---|---|
| SQLAlchemy + Flask-Migrate | `sqlite3` da biblioteca padrão + migrations próprias (`migrations.py`) com up/down e guarda destrutiva | Menos dependências e 100% testável sem framework; mantém os requisitos da Regra 12 |
| Flask-WTF (CSRF) e Flask-Limiter | CSRF por token na sessão assinada e `RateLimiter` próprio | Menos dependências; cobertos por testes |
| Backup com `age` + rclone | AES-256-GCM com chave Argon2id da senha de backup (Python puro) | Sem binário externo; gratuito e portátil |
| `DATABASE_URL` | `DATABASE_PATH` | Consequência do item 1 |
| M004 (`favorite`) | Não implementada | Era apenas exemplo do padrão expandir/contrair |
| `pipx install` | venv + gunicorn | Sem console script; o caminho Docker é o principal |
| Python 3.12 | `requires-python >= 3.11` | Compatibilidade |
