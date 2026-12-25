# Changelog

## [2.0.0] - 2026-12-25
### Segurança
- Reescrita completa: senha mestra com Argon2id, itens cifrados com AES-256-GCM (AAD por usuário/item), sessão server-side, CSRF, CSP, rate limit e bloqueio de conta.
- Corrige falhas da v1: ausência de autenticação, chave Fernet e `.env` versionados, chave dupla (sessão e cifragem).
### Adicionado
- CRUD, busca, gerador, lixeira, auditoria, troca de senha mestra, exportação cifrada, exclusão de conta.
- Importador da v1, backup/restauração cifrados, migrations M001–M003 com guarda para migrations destrutivas.
- Docker Compose com Caddy (HTTPS local), CI e release no GitHub.
