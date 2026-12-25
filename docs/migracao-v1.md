# Migrando da v1

1. Faça cópia do arquivo SQLite da v1 (tabela `password`).
2. Tenha em mãos a chave Fernet antiga (`LEGACY_FERNET_KEY`). Ela está comprometida (foi publicada no histórico do Git).
3. Copie o banco para o volume (`docker compose cp ./v1.db web:/data/v1.db`), crie seu cofre em `/setup` e rode `flask --app cofre import-legacy --db /data/v1.db --email <seu e-mail>`; depois apague `/data/v1.db`.
4. O importador é idempotente (hash por linha): rodar duas vezes não duplica.
5. **Troque as senhas reais** dos serviços importados e destrua a chave antiga e o banco da v1.
6. Arquive o repositório v1 e aponte o README para este projeto.
