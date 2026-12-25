# Segurança

## Modelo de ameaça (resumo)

Protege contra: vazamento do arquivo do banco ou de backups (itens cifrados), força bruta online (limite + bloqueio), CSRF, XSS armazenado (autoescape + CSP sem inline), acesso de outros usuários a itens (filtro por `user_id`), exposição na rede (porta só em `127.0.0.1`).

**Não protege contra:** malware ou acesso físico à máquina desbloqueada, keyloggers, comprometimento do navegador, senha mestra fraca ou perdida, memória do processo (a DEK fica em memória enquanto a sessão existe).

## Limitações conhecidas

- Sem auditoria independente da implementação criptográfica.
- Nome e URL dos itens ficam em texto no banco (para busca).
- Sessões em memória: reiniciar o app encerra todas as sessões; use 1 worker.
- Sem 2FA (roadmap v3).

## Reportar vulnerabilidade

Abra um **Security Advisory privado** em *Security → Report a vulnerability* do repositório. Não publique detalhes em issues públicas. Meta de resposta: 72 h.

## Boas práticas para quem usa

1. Senha mestra longa e única (frase-senha). 2. Faça backup e guarde a senha de backup fora do computador. 3. Mantenha a imagem atualizada (`docker compose pull && docker compose up -d`). 4. Nunca versione `.env`, `*.db`, `secrets.json` ou backups.
