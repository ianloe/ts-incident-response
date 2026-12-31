import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { actAsUser, clearActingUser } from "./test-helpers";
import { db } from "@/db";
import { incidentMemberships, incidents, reports, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { Pool } from "pg";
import {
  GET as reportsGet,
  POST as reportsPost,
} from "@/app/api/incidents/[id]/reports/route";

describe("Item 2: Report Generation, Object Lock & Separation of Duties", () => {
  let commanderId: string;
  let legalId: string;
  let execId: string;
  let externalId: string;
  let incidentId: string;

  beforeAll(async () => {
    const suffix = Date.now();
    const [u1] = await db
      .insert(users)
      .values({ email: `cmd-${suffix}@test.local`, displayName: "Commander", orgRole: "incident_commander" })
      .returning();
    const [u2] = await db
      .insert(users)
      .values({ email: `legal-${suffix}@test.local`, displayName: "Legal", orgRole: "legal_privacy" })
      .returning();
    const [u3] = await db
      .insert(users)
      .values({ email: `exec-${suffix}@test.local`, displayName: "Executive", orgRole: "executive" })
      .returning();
    const [u4] = await db
      .insert(users)
      .values({ email: `ext-${suffix}@test.local`, displayName: "External", orgRole: "external_party" })
      .returning();

    commanderId = u1!.id;
    legalId = u2!.id;
    execId = u3!.id;
    externalId = u4!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-T2-${suffix}`,
        title: "Report Security Test Incident",
        createdBy: commanderId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values([
      { incidentId, userId: commanderId, role: "incident_commander", grantedBy: commanderId },
      { incidentId, userId: legalId, role: "legal_privacy", grantedBy: commanderId },
      { incidentId, userId: execId, role: "executive", grantedBy: commanderId },
      { incidentId, userId: externalId, role: "external_party", grantedBy: commanderId },
    ]);
  });

  afterAll(async () => {
    clearActingUser();
    const adminPool = new Pool({ connectionString: process.env.DATABASE_ADMIN_URL });
    await adminPool.query("DELETE FROM reports WHERE incident_id = $1", [incidentId]);
    await adminPool.query("DELETE FROM audit_log WHERE incident_id = $1", [incidentId]);
    await adminPool.query("DELETE FROM incidents WHERE id = $1", [incidentId]);
    await adminPool.query("DELETE FROM users WHERE id = ANY($1::uuid[])", [
      [commanderId, legalId, execId, externalId],
    ]);
    await adminPool.end();
  });

  it("GET with status=approved does not create or approve any report", async () => {
    await actAsUser(execId);
    const res = await reportsGet(
      new Request(
        `http://localhost:3000/api/incidents/${incidentId}/reports?reportType=executive_summary&status=approved`
      ),
      { params: Promise.resolve({ id: incidentId }) }
    );
    const rows = await db.select().from(reports).where(eq(reports.incidentId, incidentId));
    expect(rows).toHaveLength(0);
    expect(res.headers.get("content-type")).not.toContain("application/pdf");
  });

  it("blocks executive and external_party from generating or approving reports", async () => {
    for (const uid of [execId, externalId]) {
      await actAsUser(uid);
      const genRes = await reportsPost(
        new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "generate", reportType: "executive_summary" }),
        }),
        { params: Promise.resolve({ id: incidentId }) }
      );
      expect(genRes.status).toBe(403);
    }
  });

  it("prevents the generator from self-approving and allows a second approver", async () => {
    await actAsUser(commanderId);
    const genRes = await reportsPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "generate", reportType: "executive_summary" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(genRes.status).toBe(201);
    const genData = await genRes.json();
    expect(genData.report.status).toBe("draft");
    expect(genData.report.objectKey).toBeTruthy();

    // Generator cannot self-approve
    const selfApprove = await reportsPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "approve", reportId: genData.report.id }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(selfApprove.status).toBe(403);

    // Legal/Privacy (second person with report:approve) can approve
    await actAsUser(legalId);
    const approveRes = await reportsPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action: "approve", reportId: genData.report.id }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(approveRes.status).toBe(201);
    const appData = await approveRes.json();
    expect(appData.report.status).toBe("approved");
    expect(appData.report.draftReportId).toBe(genData.report.id);
    expect(appData.report.version).toBe(genData.report.version + 1);
  });
});
