#!/usr/bin/env bash
# Instala e inicia o Cofre de Senhas localmente (Docker Compose). Custo: R$ 0.
set -euo pipefail
command -v docker >/dev/null || { echo "Docker não encontrado. Instale o Docker e tente de novo."; exit 1; }
docker compose version >/dev/null || { echo "Docker Compose v2 não encontrado."; exit 1; }
[ -f .env ] || cp .env.example .env
docker compose up -d --build
echo "Aguardando o app ficar saudável..."
for _ in $(seq 1 30); do
  if curl -ks https://127.0.0.1:8443/healthz | grep -q '"status":"ok"'; then
    echo "Pronto: https://localhost:8443"
    echo "Confie na CA local com: docker compose exec caddy caddy trust"
    exit 0
  fi
  sleep 2
done
echo "O app não respondeu a tempo. Veja: docker compose logs"; exit 1
