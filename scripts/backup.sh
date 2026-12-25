#!/usr/bin/env bash
# Backup cifrado diário. Exemplo de cron (03:00): 0 3 * * * cd /caminho/cofre-senhas && ./scripts/backup.sh
set -euo pipefail
docker compose exec -T web flask --app cofre backup
mkdir -p ./backups
docker compose cp web:/backups/. ./backups/
echo "Backups copiados para ./backups (copie também para um disco externo)."
