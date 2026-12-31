import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import { incidentMemberships, incidents, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { actAsUser, clearActingUser } from "./test-helpers";

import {
  DELETE as membersDelete,
  POST as membersPost,
} from "@/app/api/incidents/[id]/members/route";
import * as membersRoute from "@/app/api/incidents/[id]/members/route";

describe("Item 8: Role self-assignment, last IC protection, and two-person approval", () => {
  let admin1Id = "";
  let admin2Id = "";
  let icId = "";
  let responderId = "";
  let incidentId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [a1] = await db
      .insert(users)
      .values({
        email: `item8-a1-${suffix}@example.com`,
        displayName: "Item8 Admin 1",
        passwordHash: "hash",
        orgRole: "administrator",
        totpEnabled: true,
      })
      .returning();
    admin1Id = a1!.id;

    const [a2] = await db
      .insert(users)
      .values({
        email: `item8-a2-${suffix}@example.com`,
        displayName: "Item8 Admin 2",
        passwordHash: "hash",
        orgRole: "administrator",
        totpEnabled: true,
      })
      .returning();
    admin2Id = a2!.id;

    const [ic] = await db
      .insert(users)
      .values({
        email: `item8-ic-${suffix}@example.com`,
        displayName: "Item8 IC",
        passwordHash: "hash",
        orgRole: "incident_commander",
        totpEnabled: true,
      })
      .returning();
    icId = ic!.id;

    const [resp] = await db
      .insert(users)
      .values({
        email: `item8-resp-${suffix}@example.com`,
        displayName: "Item8 Responder",
        passwordHash: "hash",
        orgRole: "responder",
        totpEnabled: true,
      })
      .returning();
    responderId = resp!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM8-${suffix}`,
        title: "Item 8 Members Test",
        summary: "Members test",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        createdBy: icId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values([
      { incidentId, userId: admin1Id, role: "administrator", grantedBy: icId },
      { incidentId, userId: admin2Id, role: "administrator", grantedBy: icId },
      { incidentId, userId: icId, role: "incident_commander", grantedBy: icId },
      { incidentId, userId: responderId, role: "responder", grantedBy: icId },
    ]);
  });

  afterAll(async () => {
    clearActingUser();
  });

  it("blocks changing own incident role", async () => {
    await actAsUser(admin1Id);
    const res = await membersPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId: admin1Id, role: "incident_commander" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(res.status).toBe(403);
  });

  it("refuses to downgrade or remove the last incident commander", async () => {
    await actAsUser(admin1Id);

    const downgradeRes = await membersPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId: icId, role: "responder" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(downgradeRes.status).toBe(409);

    const removeRes = await membersDelete(
      new Request(
        `http://localhost:3000/api/incidents/${incidentId}/members?userId=${icId}`,
        { method: "DELETE" }
      ),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(removeRes.status).toBe(409);
  });

  it("requires a second person's approval when an administrator grants an evidence role", async () => {
    await actAsUser(admin1Id);
    const grantRes = await membersPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/members`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ userId: responderId, role: "evidence_custodian" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(grantRes.status).toBe(202);
    const grantData = await grantRes.json();
    expect(grantData.status).toBe("pending_approval");
    const approvalId = grantData.approval.id as string;

    const patchHandler = (
      membersRoute as Record<
        string,
        (req: Request, ctx: { params: Promise<{ id: string }> }) => Promise<Response>
      >
    ).PATCH;
    expect(typeof patchHandler).toBe("function");

    // Same admin cannot approve their own grant
    const selfApprove = await patchHandler!(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/members`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approvalId, decision: "approve" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(selfApprove.status).toBe(403);

    // Second admin approves -> membership becomes evidence_custodian
    await actAsUser(admin2Id);
    const secondApprove = await patchHandler!(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/members`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approvalId, decision: "approve" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(secondApprove.status).toBe(200);

    const [m] = await db
      .select()
      .from(incidentMemberships)
      .where(eq(incidentMemberships.userId, responderId))
      .limit(1);
    expect(m?.role).toBe("evidence_custodian");
  });
});
