import { migrate } from "drizzle-orm/node-postgres/migrator";
import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";

async function runMigrations() {
  const adminUrl = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL;
  if (!adminUrl) {
    throw new Error("DATABASE_ADMIN_URL or DATABASE_URL must be set");
  }

  const pool = new Pool({ connectionString: adminUrl });
  const db = drizzle(pool);

  console.log("Running Drizzle migrations...");
  await migrate(db, { migrationsFolder: "./drizzle" });

  // Enforce append-only and column-level privilege separation for ir_app role
  console.log("Enforcing append-only and evidence privileges for ir_app...");
  await pool.query(`
    DO $$
    BEGIN
      IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'ir_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ir_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ir_app;

        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log, audit_checkpoints, custody_events, evidence_derived_objects, evidence_scan_results, reports FROM ir_app;
        GRANT SELECT, INSERT ON TABLE audit_log, audit_checkpoints, custody_events, evidence_derived_objects, evidence_scan_results, reports TO ir_app;

        REVOKE DELETE, TRUNCATE ON TABLE incidents FROM ir_app;

        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE evidence_items FROM ir_app;
        GRANT SELECT, INSERT ON TABLE evidence_items TO ir_app;
        GRANT UPDATE (current_custodian_id, legal_hold, version) ON TABLE evidence_items TO ir_app;
      END IF;
    END
    $$;
  `);

  await pool.end();
  console.log("Migrations and privilege hardening complete.");
}

runMigrations().catch((err) => {
  console.error("Migration failed:", err);
  process.exit(1);
});
