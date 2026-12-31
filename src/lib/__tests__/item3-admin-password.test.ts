import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { actAsUser, clearActingUser } from "./test-helpers";
import { db } from "@/db";
import { users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { hash } from "@node-rs/argon2";
import { Pool } from "pg";
import { PATCH as adminUsersPatch } from "@/app/api/admin/users/route";
import { POST as changePasswordPost } from "@/app/api/auth/change-password/route";
import { GET as incidentsGet } from "@/app/api/incidents/route";

describe("Item 3: Admin Password, Account Lifecycle & Seed Hardening", () => {
  let adminId: string;
  let targetId: string;

  beforeAll(async () => {
    const pwHash = await hash("ValidPassword!2026", { memoryCost: 19456, timeCost: 2, parallelism: 1 });
    const suffix = Date.now();
    const [u1] = await db
      .insert(users)
      .values({
        email: `admin-t3-${suffix}@test.local`,
        displayName: "Admin T3",
        passwordHash: pwHash,
        orgRole: "administrator",
      })
      .returning();
    const [u2] = await db
      .insert(users)
      .values({
        email: `user-t3-${suffix}@test.local`,
        displayName: "User T3",
        passwordHash: pwHash,
        orgRole: "responder",
      })
      .returning();
    adminId = u1!.id;
    targetId = u2!.id;
  });

  afterAll(async () => {
    clearActingUser();
    const adminPool = new Pool({ connectionString: process.env.DATABASE_ADMIN_URL });
    await adminPool.query("DELETE FROM audit_log WHERE actor_id = ANY($1::uuid[])", [
      [adminId, targetId],
    ]);
    await adminPool.query("DELETE FROM users WHERE id = ANY($1::uuid[])", [[adminId, targetId]]);
    await adminPool.end();
  });

  it("fails seed when SEED_ADMIN_PASSWORD is missing or shorter than 14 characters", async () => {
    const { seedDatabase } = await import("@/db/seed-lib");
    await expect(seedDatabase({ adminPassword: "" })).rejects.toThrow(/SEED_ADMIN_PASSWORD/i);
    await expect(seedDatabase({ adminPassword: "short123" })).rejects.toThrow(/14/);
  });

  it("invalidates a disabled user's session immediately", async () => {
    // Target user has an active session
    await actAsUser(targetId);
    const beforeRes = await incidentsGet();
    expect(beforeRes.status).toBe(200);

    // Admin disables target user
    await actAsUser(adminId);
    const disableRes = await adminUsersPatch(
      new Request("http://localhost:3000/api/admin/users", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          action: "set_active",
          userId: targetId,
          isActive: false,
        }),
      })
    );
    expect(disableRes.status).toBe(200);

    // Disabled user's existing session is now rejected immediately
    await actAsUser(targetId);
    const afterRes = await incidentsGet();
    expect(afterRes.status).toBe(401);
  });

  it("blocks protected routes when mustChangePassword is true until changed", async () => {
    await db
      .update(users)
      .set({ isActive: true, mustChangePassword: true })
      .where(eq(users.id, targetId));

    await actAsUser(targetId);
    const blockedRes = await incidentsGet();
    expect(blockedRes.status).toBe(401);

    const changeRes = await changePasswordPost(
      new Request("http://localhost:3000/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          currentPassword: "ValidPassword!2026",
          newPassword: "NewStrongPassword!2026",
        }),
      })
    );
    expect(changeRes.status).toBe(200);

    const allowedRes = await incidentsGet();
    expect(allowedRes.status).toBe(200);
  });
});
