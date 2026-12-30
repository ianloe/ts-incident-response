# Backup and Restore

## Backup

Run `./scripts/backup.sh` to dump the PostgreSQL 19 database in custom format (`pg_dump -Fc`) and generate a `SHA256SUMS` manifest. Archive the RustFS `/data` volume alongside the database dump so WORM-locked originals and audit checkpoints are preserved together.

## Restore & Integrity Verification

Run `./scripts/restore.sh <backup_directory>` to:
1. Verify the backup `SHA256SUMS` checksum.
2. Restore the PostgreSQL database (`pg_restore --clean --if-exists`).
3. Re-apply `ir_app` privilege restrictions (`REVOKE UPDATE, DELETE` on `audit_log` and `custody_events`).
4. Run `verifyAuditChain()` to confirm zero tampering across all audit entries.
