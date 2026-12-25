# Criptografia

1. **Senha mestra** (NFKC) nunca armazenada.
2. **auth_hash**: Argon2id (m=64 MiB, t=3, p=1 por padrão), formato PHC, para autenticação.
3. **KEK**: Argon2id com `kdf_salt` aleatório de 16 bytes distinto do salt do hash, saída de 32 bytes.
4. **DEK**: 32 bytes aleatórios. `wrapped_dek = nonce(12) || AESGCM(KEK, DEK, AAD="dek:v1:<user_id>")`.
5. **Item**: `payload_enc = nonce(12) || AESGCM(DEK, JSON{username,password,notes}, AAD="item:v1:<user_id>:<item_id>")`.
6. Cada operação usa `os.urandom(12)` como nonce. Trocar a senha mestra só re-embrulha a DEK (itens não são recifrados).
7. **Backup**: `COFREBK1 || (m,t,p) || salt || nonce || AESGCM(key_do_Argon2id(senha_de_backup), sqlite, AAD="cofre-backup:v1")`.
8. IP na auditoria: `HMAC-SHA256(AUDIT_HMAC_KEY, ip)`.

Segredos de servidor (`FLASK_SECRET_KEY`, `AUDIT_HMAC_KEY`) são gerados no primeiro start em `/data/secrets.json` (0600) e **não** cifram itens.
