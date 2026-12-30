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

  // Enforce append-only privilege separation on audit_log for ir_app role
  console.log("Enforcing append-only privileges on audit_log...");
  await pool.query(`
    DO $$
    BEGIN
      IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'ir_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ir_app;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ir_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log FROM ir_app;
        GRANT SELECT, INSERT ON TABLE audit_log TO ir_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_checkpoints FROM ir_app;
        GRANT SELECT, INSERT ON TABLE audit_checkpoints TO ir_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE custody_events FROM ir_app;
        GRANT SELECT, INSERT ON TABLE custody_events TO ir_app;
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
