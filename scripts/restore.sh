#!/usr/bin/env sh
set -eu

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <backup_directory>"
  exit 1
fi

BACKUP_DIR="$1"
echo "Verifying backup checksum..."
(cd "$BACKUP_DIR" && (sha256sum -c SHA256SUMS 2>/dev/null || shasum -a 256 -c SHA256SUMS))

echo "Restoring PostgreSQL database..."
docker exec -i ir-command-postgres pg_restore -U postgres -d ir_command --clean --if-exists < "$BACKUP_DIR/ir_command.dump"

echo "Re-applying privilege separation and verifying audit chain..."
docker run --rm -v "$PWD:/app" -v ir_node_modules:/app/node_modules -w /app \
  -e DATABASE_ADMIN_URL="postgres://postgres:${POSTGRES_PASSWORD:-change_me_postgres_admin_password}@host.docker.internal:5439/ir_command" \
  -e DATABASE_URL="postgres://ir_app:${IR_APP_DB_PASSWORD:-change_me_ir_app_password}@host.docker.internal:5439/ir_command" \
  node:24-alpine sh -c "npm run db:migrate && npx tsx -e 'import { verifyAuditChain } from \"./src/lib/audit\"; verifyAuditChain().then(r => { console.log(r); if (!r.valid) process.exit(1); })'"

echo "Restore and integrity verification complete."
