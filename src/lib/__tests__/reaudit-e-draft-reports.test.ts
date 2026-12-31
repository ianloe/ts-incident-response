import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import { auditLog, incidentMemberships, incidents, reports, users } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { actAsUser, clearActingUser } from "./test-helpers";
import { GET as reportsGet } from "@/app/api/incidents/[id]/reports/route";
import { putLockedEvidenceObject } from "@/lib/s3";
import { sha256Hex } from "@/lib/crypto";

describe("Re-audit Task E: Report draft & redaction access control", () => {
  let icId = "";
  let execId = "";
  let extId = "";
  let incidentId = "";
  let draftReportId = "";
  let approvedUnredactedId = "";
  let approvedRedactedId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [ic] = await db
      .insert(users)
      .values({
        email: `reaudit-e-ic-${suffix}@test.local`,
        displayName: "Task E IC",
        passwordHash: "hash",
        orgRole: "incident_commander",
        totpEnabled: true,
      })
      .returning();
    icId = ic!.id;

    const [ex] = await db
      .insert(users)
      .values({
        email: `reaudit-e-exec-${suffix}@test.local`,
        displayName: "Task E Exec",
        passwordHash: "hash",
        orgRole: "executive",
        totpEnabled: true,
      })
      .returning();
    execId = ex!.id;

    const [ext] = await db
      .insert(users)
      .values({
        email: `reaudit-e-ext-${suffix}@test.local`,
        displayName: "Task E External",
        passwordHash: "hash",
        orgRole: "external_party",
        totpEnabled: true,
      })
      .returning();
    extId = ext!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-REAUDIT-E-${suffix}`,
        title: "Task E Report Test",
        summary: "Test",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        createdBy: icId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values([
      { incidentId, userId: icId, role: "incident_commander", grantedBy: icId },
      { incidentId, userId: execId, role: "executive", grantedBy: icId },
      { incidentId, userId: extId, role: "external_party", grantedBy: icId },
    ]);

    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    const pdfBytes = Buffer.from("%PDF-1.4\n%test\n");
    const pdfSha = sha256Hex(pdfBytes);

    const kDraft = `reaudit-e/${suffix}/draft.pdf`;
    const kAppUnred = `reaudit-e/${suffix}/app-unred.pdf`;
    const kAppRed = `reaudit-e/${suffix}/app-red.pdf`;
    for (const k of [kDraft, kAppUnred, kAppRed]) {
      await putLockedEvidenceObject({
        bucket,
        key: k,
        body: pdfBytes,
        contentType: "application/pdf",
        retainUntil: new Date(Date.now() + 86_400_000),
        legalHold: false,
      });
    }

    const [dRep] = await db
      .insert(reports)
      .values({
        incidentId,
        reportType: "executive_summary",
        version: 1,
        isRedacted: false,
        status: "draft",
        sha256: pdfSha,
        objectKey: kDraft,
        generatedBy: icId,
      })
      .returning();
    draftReportId = dRep!.id;

    const [appUnred] = await db
      .insert(reports)
      .values({
        incidentId,
        reportType: "executive_summary",
        version: 2,
        isRedacted: false,
        status: "approved",
        sha256: pdfSha,
        objectKey: kAppUnred,
        generatedBy: icId,
        approvedBy: icId,
        approvedAt: new Date(),
      })
      .returning();
    approvedUnredactedId = appUnred!.id;

    const [appRed] = await db
      .insert(reports)
      .values({
        incidentId,
        reportType: "executive_summary",
        version: 3,
        isRedacted: true,
        status: "approved",
        sha256: pdfSha,
        objectKey: kAppRed,
        generatedBy: icId,
        approvedBy: icId,
        approvedAt: new Date(),
      })
      .returning();
    approvedRedactedId = appRed!.id;
  });

  afterAll(() => {
    clearActingUser();
  });

  it("blocks executive from drafts and allows approved reports with audit logging", async () => {
    await actAsUser(execId);

    const listRes = await reportsGet(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(listRes.status).toBe(200);
    const listData = await listRes.json();
    const ids = listData.reports.map((r: { id: string }) => r.id);
    expect(ids).not.toContain(draftReportId);
    expect(ids).toContain(approvedUnredactedId);
    expect(ids).toContain(approvedRedactedId);

    const dlDraft = await reportsGet(
      new Request(
        `http://localhost:3000/api/incidents/${incidentId}/reports?reportId=${draftReportId}`
      ),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(dlDraft.status).toBe(403);

    const dlApproved = await reportsGet(
      new Request(
        `http://localhost:3000/api/incidents/${incidentId}/reports?reportId=${approvedUnredactedId}`
      ),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(dlApproved.status).toBe(200);

    const [audit] = await db
      .select()
      .from(auditLog)
      .where(eq(auditLog.action, "report.downloaded"))
      .orderBy(desc(auditLog.seq))
      .limit(1);
    expect(audit?.targetId).toBe(approvedUnredactedId);
  });

  it("restricts external_party to approved redacted reports only", async () => {
    await actAsUser(extId);

    const listRes = await reportsGet(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`),
      { params: Promise.resolve({ id: incidentId }) }
    );
    const listData = await listRes.json();
    const ids = listData.reports.map((r: { id: string }) => r.id);
    expect(ids).toEqual([approvedRedactedId]);

    const dlUnred = await reportsGet(
      new Request(
        `http://localhost:3000/api/incidents/${incidentId}/reports?reportId=${approvedUnredactedId}`
      ),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(dlUnred.status).toBe(403);

    const dlRed = await reportsGet(
      new Request(
        `http://localhost:3000/api/incidents/${incidentId}/reports?reportId=${approvedRedactedId}`
      ),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(dlRed.status).toBe(200);
  });
});
