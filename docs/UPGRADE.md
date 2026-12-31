# Upgrade Guide for Existing Installations

Follow these steps when upgrading an existing IR Command deployment to `security-fixes`:

1. **Back up PostgreSQL and RustFS** before applying migrations.
2. **Update environment variables** (`.env`):
   - Remove `SESSION_SECRET` (no longer used).
   - Set strong non-placeholder values for `POSTGRES_PASSWORD`, `IR_APP_DB_PASSWORD`, `ENCRYPTION_KEY`, `AUDIT_SIGNING_SECRET`, `EXPORT_SIGNING_SECRET`, `S3_ACCESS_KEY`, and `S3_SECRET_KEY`.
   - Set `SEED_ADMIN_PASSWORD` (minimum 14 characters) if running `npm run db:seed`.
   - Set `TRUSTED_PROXY_COUNT` to the number of reverse proxies in front of the app when using `X-Forwarded-For`.
   - Set `CLAMD_HOST=clamav` and `CLAMD_PORT=3310` for malware scanning.
3. **Run Drizzle migrations and privilege hardening** (`0006` through `0014`):
   ```sh
   npm run db:migrate
   ```
   This applies the new tables (`custody_transfer_requests`, `rate_limits`, `recovery_codes`, `member_role_approvals`), `audit_log` columns (`chain_seq`, `epoch`, `hash_version`), and `ir_app` privilege revocations (`DELETE`/`TRUNCATE` revoked on `audit_log`, `audit_checkpoints`, `custody_events`, `evidence_items`, `evidence_derived_objects`, `reports`, and `incidents`, with column-level `UPDATE` on `evidence_items`).
4. **Flag existing accounts still using the legacy default password** and revoke their active sessions:
   ```sh
   npx tsx scripts/flag-default-passwords.ts
   ```
5. **Reconcile any pre-existing audit chain forks** (if upgrading a database written before Item 4):
   ```sh
   npx tsx scripts/record-audit-epoch.ts "Post-upgrade chain epoch after advisory lock deployment"
   ```
6. **Rebuild and start all services** with Docker Compose:
   ```sh
   docker compose build
   docker compose up -d
   ```
