import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import { evidenceItems, incidentMemberships, incidents, users } from "@/db/schema";
import { actAsUser, clearActingUser } from "./test-helpers";
import { POST as evidencePost } from "@/app/api/incidents/[id]/evidence/route";
import { POST as downloadPost } from "@/app/api/evidence/[evidenceId]/download/route";
import { POST as derivedPost } from "@/app/api/evidence/[evidenceId]/derived/route";
import { putLockedEvidenceObject } from "@/lib/s3";
import { sha256Hex } from "@/lib/crypto";

describe("Item 14: Upload size limits, quarantine, retention bounds, and derived scans", () => {
  let userId = "";
  let incidentId = "";
  let quarantinedEvidenceId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [u] = await db
      .insert(users)
      .values({
        email: `item14-${suffix}@example.com`,
        displayName: "Item14 Custodian",
        passwordHash: "hash",
        orgRole: "evidence_custodian",
        totpEnabled: true,
      })
      .returning();
    userId = u!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM14-${suffix}`,
        title: "Item 14 Upload Test",
        summary: "Upload hardening",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        createdBy: userId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values({
      incidentId,
      userId,
      role: "evidence_custodian",
      grantedBy: userId,
    });

    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    const bytes = Buffer.from("quarantined-content");
    const put = await putLockedEvidenceObject({
      bucket,
      key: `item14/${suffix}/quarantined.bin`,
      body: bytes,
      contentType: "application/octet-stream",
      retainUntil: new Date(Date.now() + 86_400_000),
      legalHold: false,
    });

    const [ev] = await db
      .insert(evidenceItems)
      .values({
        incidentId,
        tagNumber: `EV-ITEM14-${suffix}`,
        title: "Quarantined item",
        what: "File",
        sourceSystem: "host-1",
        collectedBy: userId,
        currentCustodianId: userId,
        collectedAtClient: new Date(),
        whereLocation: "dc-1",
        howCollected: "upload",
        toolUsed: "browser",
        sha256Server: sha256Hex(bytes),
        objectKey: `item14/${suffix}/quarantined.bin`,
        objectVersionId: put.versionId,
        scanStatus: "scan_unavailable",
      })
      .returning();
    quarantinedEvidenceId = ev!.id;
  });

  afterAll(async () => {
    clearActingUser();
  });

  it("blocks download of quarantined (unscanned) evidence with 423", async () => {
    await actAsUser(userId);
    const res = await downloadPost(
      new Request(`http://localhost:3000/api/evidence/${quarantinedEvidenceId}/download`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ purpose: "Attempt download while quarantined" }),
      }),
      { params: Promise.resolve({ evidenceId: quarantinedEvidenceId }) }
    );
    expect(res.status).toBe(423);
  });

  it("rejects oversized Content-Length before reading body (413)", async () => {
    await actAsUser(userId);
    const res = await evidencePost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/evidence`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(500 * 1024 * 1024),
        },
        body: JSON.stringify({ title: "Too big" }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(res.status).toBe(413);
  });

  it("rejects invalid dates and retentionDays outside 1..3650", async () => {
    await actAsUser(userId);
    const badDateRes = await evidencePost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/evidence`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: "physical",
          title: "Physical disk",
          what: "HDD",
          sourceSystem: "srv-1",
          whereLocation: "rack-1",
          howCollected: "manual",
          toolUsed: "bag",
          collectedAtClient: "not-a-date",
        }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(badDateRes.status).toBe(400);

    const badRetRes = await evidencePost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/evidence`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: "physical",
          title: "Physical disk",
          what: "HDD",
          sourceSystem: "srv-1",
          whereLocation: "rack-1",
          howCollected: "manual",
          toolUsed: "bag",
          retentionDays: 9999,
        }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(badRetRes.status).toBe(400);
  });

  it("checks sha256Client on derived uploads and rejects mismatch", async () => {
    await actAsUser(userId);
    const form = new FormData();
    form.set("kind", "preview");
    form.set("description", "Derived preview");
    form.set("sha256Client", "0".repeat(64));
    form.set("file", new File(["hello derived"], "preview.txt", { type: "text/plain" }));

    const res = await derivedPost(
      new Request(`http://localhost:3000/api/evidence/${quarantinedEvidenceId}/derived`, {
        method: "POST",
        body: form,
      }),
      { params: Promise.resolve({ evidenceId: quarantinedEvidenceId }) }
    );
    expect(res.status).toBe(400);
  });
});
