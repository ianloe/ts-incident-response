import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { verify } from "@node-rs/argon2";
import { sessions, users } from "../src/db/schema";
import { and, eq, isNull } from "drizzle-orm";

const LEGACY_DEFAULT_PASSWORD = "ChangeMeImmediately!2026";

async function main() {
  const adminUrl = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL;
  if (!adminUrl) {
    throw new Error("DATABASE_ADMIN_URL or DATABASE_URL must be set");
  }

  const pool = new Pool({ connectionString: adminUrl });
  const db = drizzle(pool);

  const allUsers = await db.select().from(users);
  let flagged = 0;

  for (const u of allUsers) {
    if (!u.passwordHash) continue;
    const isDefault = await verify(u.passwordHash, LEGACY_DEFAULT_PASSWORD).catch(() => false);
    if (isDefault) {
      await db
        .update(users)
        .set({ mustChangePassword: true, updatedAt: new Date() })
        .where(eq(users.id, u.id));
      await db
        .update(sessions)
        .set({ revokedAt: new Date(), revokeReason: "legacy_default_password_flagged" })
        .where(and(eq(sessions.userId, u.id), isNull(sessions.revokedAt)));
      flagged += 1;
      console.log(`Flagged mustChangePassword and revoked sessions for ${u.email}`);
    }
  }

  await pool.end();
  console.log(`Complete. Flagged ${flagged} account(s).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
