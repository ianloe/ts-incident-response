# Upgrade Guide (Security Hardening)

When upgrading an existing IR Command installation:

1. **Database Migrations**:
   Run `npm run db:migrate` to apply all new Drizzle migrations (`0006_*` through the latest migration).
2. **Flag Legacy Default Passwords**:
   Because SQL cannot verify Argon2id hashes directly, run the one-off verification script to flag any existing account still using the legacy default password (`must_change_password = true`) and revoke its active sessions:
   ```sh
   npx tsx scripts/flag-default-passwords.ts
   ```
3. **Environment Secrets**:
   Ensure `SEED_ADMIN_PASSWORD` (14+ characters) is set for fresh seeds, and ensure strong random values are set in `.env` for `ENCRYPTION_KEY`, `AUDIT_SIGNING_SECRET`, `POSTGRES_PASSWORD`, and `IR_APP_DB_PASSWORD`.
