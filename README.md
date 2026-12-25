# Cofre de Senhas v2

Gerenciador de senhas **gratuito, de código aberto (MIT) e self-hosted**: roda só na sua máquina, sem servidor central, sem conta em nuvem e sem custo para o desenvolvedor nem para o usuário. É a reescrita segura do `flask.password.manager` (v1), que não tinha login e teve a chave de criptografia publicada no histórico do Git.

> **Status:** projeto educacional/pessoal. A criptografia usa apenas primitivas de bibliotecas consolidadas (`cryptography`, `argon2-cffi`), mas **não passou por auditoria independente**. Leia [SECURITY.md](SECURITY.md) antes de guardar senhas reais.

## Recursos

- Senha mestra com Argon2id; nunca armazenada. **Sem recuperação**: esqueceu, perdeu.
- Itens cifrados com AES-256-GCM (usuário, senha e notas), vinculados ao usuário e ao item (AAD).
- Login com limite de tentativas, bloqueio temporário, sessão com expiração (15 min ociosa, 8 h total), CSRF, CSP e cookies `HttpOnly`/`SameSite=Strict`.
- CRUD de itens, busca, gerador de senhas, copiar com limpeza em 30 s, lixeira de 30 dias.
- Trocar senha mestra, exportar cofre cifrado, excluir conta (LGPD), auditoria visível.
- Importador dos dados da v1, backup cifrado e restauração, migrations versionadas com guarda contra migrations destrutivas.

## Instalação (Docker, ≈ 5 minutos)

```bash
git clone https://github.com/joseabrantesjr/cofre-senhas.git
cd cofre-senhas
./scripts/install.sh            # cria .env, sobe web + Caddy (HTTPS local)
docker compose exec caddy caddy trust   # opcional: confiar na CA local do Caddy
```

Abra **https://localhost:8443** e crie seu cofre em `/setup` (só funciona enquanto não existe usuário). A porta é publicada apenas em `127.0.0.1`.

### Sem Docker (Linux/macOS)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install .
export COOKIE_SECURE=false COFRE_DATA_DIR="$HOME/.cofre"
gunicorn --workers 1 --threads 4 --bind 127.0.0.1:8080 cofre.wsgi:app
```

Acesse `http://127.0.0.1:8080`. Use sempre **1 worker** (as sessões ficam em memória).

## Operação

```bash
docker compose exec web flask --app cofre db-status          # migrations aplicadas
docker compose exec web flask --app cofre create-user        # usuário adicional
docker compose exec web flask --app cofre purge-deleted      # esvazia a lixeira (> 30 dias)
BACKUP_PASSPHRASE='uma-senha-forte-de-backup' ./scripts/backup.sh   # backup cifrado
docker compose exec web flask --app cofre restore /backups/<arquivo>.bak --yes   # restaura (pare o app antes)
```

Guarde cópias dos backups em outro disco. Backup na mesma máquina não protege contra perda do disco.

### Migrar da v1

```bash
docker compose cp ./v1.db web:/data/v1.db
LEGACY_FERNET_KEY='<chave antiga>' docker compose exec -e LEGACY_FERNET_KEY web \
  flask --app cofre import-legacy --db /data/v1.db --email voce@dominio
docker compose exec web rm /data/v1.db
```

**A chave da v1 vazou**: trate todas as senhas importadas como comprometidas, troque-as nos serviços reais e destrua a chave. Veja [docs/migracao-v1.md](docs/migracao-v1.md).

## Desenvolvimento

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                 # unitários (crypto, serviço, migrations, backup) + integração web
ruff check . && mypy src
```

Estrutura: `src/cofre` (código), `tests/` (unit e integration), `docs/` (arquitetura, criptografia, API), `deploy`-related em `compose.yaml`, `Caddyfile`, `Dockerfile`.

Documentação: [docs/architecture.md](docs/architecture.md) · [docs/crypto.md](docs/crypto.md) · [docs/api.md](docs/api.md) · [docs/DESVIOS-DO-GUIA.md](docs/DESVIOS-DO-GUIA.md).

## Licença

MIT. Veja [LICENSE](LICENSE).
