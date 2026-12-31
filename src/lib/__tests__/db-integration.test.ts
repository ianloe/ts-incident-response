import { describe, expect, it } from "vitest";
import { Pool } from "pg";
import { appendAuditLog, verifyAuditChain } from "../audit";
import { db } from "@/db";
import { incidentMemberships, incidents, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getIncidentAccess } from "../rbac";

const hasDb = Boolean(process.env.DATABASE_URL && process.env.DATABASE_ADMIN_URL);

describe.skipIf(!hasDb)("Phase 1 PostgreSQL Integration: Audit Chain & Restricted Isolation", () => {
  it("enforces INSERT/SELECT only on audit_log for ir_app role", async () => {
    const appPool = new Pool({ connectionString: process.env.DATABASE_URL });
    await appendAuditLog({
      action: "test.privilege_check",
      targetType: "system",
      targetId: "audit_log",
    });

    await expect(
      appPool.query("UPDATE audit_log SET action = 'tampered' WHERE seq = 1")
    ).rejects.toThrow(/permission denied/i);

    await expect(
      appPool.query("DELETE FROM audit_log WHERE seq = 1")
    ).rejects.toThrow(/permission denied/i);

    await appPool.end();
  });

  it("verifies valid audit chain and detects DBA-level tampering", async () => {
    const validResult = await verifyAuditChain();
    expect(validResult.valid).toBe(true);

    // Simulate a DBA tampering directly via admin connection, then restore
    const adminPool = new Pool({ connectionString: process.env.DATABASE_ADMIN_URL });
    const { rows } = await adminPool.query<{ seq: string; action: string }>(
      "SELECT seq, action FROM audit_log ORDER BY seq DESC LIMIT 1"
    );
    const targetSeq = rows[0]!.seq;
    const originalAction = rows[0]!.action;

    await adminPool.query("UPDATE audit_log SET action = 'dba.tampered' WHERE seq = $1", [
      targetSeq,
    ]);
    const tamperedResult = await verifyAuditChain();
    expect(tamperedResult.valid).toBe(false);
    expect(tamperedResult.brokenAtSeq).toBe(Number(targetSeq));

    // Restore so subsequent tests/app state remain clean
    await adminPool.query("UPDATE audit_log SET action = $1 WHERE seq = $2", [
      originalAction,
      targetSeq,
    ]);
    await adminPool.end();

    const restoredResult = await verifyAuditChain();
    expect(restoredResult.valid).toBe(true);
  });

  it("hides restricted incidents from unassigned users including administrators", async () => {
    const [admin] = await db.select().from(users).limit(1);
    expect(admin).toBeDefined();

    const [otherUser] = await db
      .insert(users)
      .values({
        email: `isolated-${Date.now()}@ir-command.local`,
        displayName: "Unassigned Admin",
        orgRole: "administrator",
      })
      .returning();

    const [restrictedInc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-TEST-${Date.now()}`,
        title: "Insider Threat Restricted Case",
        isRestricted: true,
        aiEnabled: false,
        createdBy: admin!.id,
      })
      .returning();

    try {
      await db.insert(incidentMemberships).values({
        incidentId: restrictedInc!.id,
        userId: admin!.id,
        role: "incident_commander",
        grantedBy: admin!.id,
      });

      const assignedAccess = await getIncidentAccess(admin!.id, restrictedInc!.id);
      expect(assignedAccess).not.toBeNull();

      const unassignedAccess = await getIncidentAccess(otherUser!.id, restrictedInc!.id);
      expect(unassignedAccess).toBeNull();
    } finally {
      const { Pool } = await import("pg");
      const adminPool = new Pool({ connectionString: process.env.DATABASE_ADMIN_URL });
      try {
        await adminPool.query("DELETE FROM incident_memberships WHERE incident_id = $1", [restrictedInc!.id]);
        await adminPool.query("DELETE FROM incidents WHERE id = $1", [restrictedInc!.id]);
      } finally {
        await adminPool.end();
      }
      await db.delete(users).where(eq(users.id, otherUser!.id));
    }
  });
});
