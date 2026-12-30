#!/usr/bin/env sh
set -eu

BACKUP_DIR="${1:-./backups/$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$BACKUP_DIR"

echo "Creating IR Command backup in $BACKUP_DIR..."
docker exec ir-command-postgres pg_dump -U postgres -Fc ir_command > "$BACKUP_DIR/ir_command.dump"
sha256sum "$BACKUP_DIR/ir_command.dump" > "$BACKUP_DIR/SHA256SUMS" 2>/dev/null || shasum -a 256 "$BACKUP_DIR/ir_command.dump" > "$BACKUP_DIR/SHA256SUMS"

echo "Backup complete. Copy RustFS /data volume alongside $BACKUP_DIR for full WORM evidence archival."
