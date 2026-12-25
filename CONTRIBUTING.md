# Contribuindo

1. Faça fork e crie uma branch (`feat/...`, `fix/...`). 2. Commits em Conventional Commits (`fix(auth): bloqueia após 5 falhas`).
3. Rode `pytest`, `ruff check .` e `mypy src` antes do PR. 4. Nunca inclua segredos; o `gitleaks` roda no CI.
5. Mudanças em criptografia exigem teste novo com vetores e descrição do impacto em dados já gravados.
