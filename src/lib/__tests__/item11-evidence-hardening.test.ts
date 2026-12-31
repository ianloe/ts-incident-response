import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import {
  custodyEvents,
  evidenceDerivedObjects,
  evidenceItems,
  incidentMemberships,
  incidents,
  users,
} from "@/db/schema";
import { actAsUser, clearActingUser } from "./test-helpers";
import { POST as verifyIntegrityPost } from "@/app/api/incidents/[id]/verify-integrity/route";
import { putLockedEvidenceObject } from "@/lib/s3";
import { sha256Hex } from "@/lib/crypto";
import { appendAuditLog } from "@/lib/audit";
import { Pool } from "pg";

describe("Item 11: Evidence DB privileges, versioned S3 reads, derived & custody/audit hash checks", () => {
  let userId = "";
  let incidentId = "";
  let evidenceId = "";
  let derivedId = "";
  let evidenceObjectKey = "";
  let v1Hash = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [u] = await db
      .insert(users)
      .values({
        email: `item11-${suffix}@example.com`,
        displayName: "Item11 Custodian",
        passwordHash: "hash",
        orgRole: "evidence_custodian",
        totpEnabled: true,
      })
      .returning();
    userId = u!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM11-${suffix}`,
        title: "Item 11 Evidence Hardening",
        summary: "Hardening test",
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
    const v1Bytes = Buffer.from(`evidence-v1-${suffix}`);
    v1Hash = sha256Hex(v1Bytes);
    evidenceObjectKey = `item11/${suffix}/ev.bin`;
    const put1 = await putLockedEvidenceObject({
      bucket,
      key: evidenceObjectKey,
      body: v1Bytes,
      contentType: "application/octet-stream",
      retainUntil: new Date(Date.now() + 86_400_000),
      legalHold: false,
    });

    // Upload a second version to the same key so "latest" differs from v1
    await putLockedEvidenceObject({
      bucket,
      key: evidenceObjectKey,
      body: Buffer.from(`evidence-v2-different-${suffix}`),
      contentType: "application/octet-stream",
      retainUntil: new Date(Date.now() + 86_400_000),
      legalHold: false,
    });

    const [ev] = await db
      .insert(evidenceItems)
      .values({
        incidentId,
        tagNumber: `EV-ITEM11-${suffix}`,
        title: "Versioned evidence",
        what: "Binary",
        sourceSystem: "host-1",
        collectedBy: userId,
        currentCustodianId: userId,
        collectedAtClient: new Date(),
        whereLocation: "dc-1",
        howCollected: "dd",
        toolUsed: "dd",
        sha256Server: v1Hash,
        objectKey: evidenceObjectKey,
        objectVersionId: put1.versionId,
      })
      .returning();
    evidenceId = ev!.id;

    await db.insert(custodyEvents).values({
      evidenceId,
      action: "collect",
      actorId: userId,
      purpose: "Initial collection",
      sha256AtEvent: v1Hash,
    });

    await appendAuditLog({
      incidentId,
      actorId: userId,
      action: "evidence.collected",
      targetType: "evidence",
      targetId: evidenceId,
      payload: { tagNumber: ev!.tagNumber, sha256Server: v1Hash },
    });

    // Derived object with intentionally mismatched hash to verify derived checking
    const derivedKey = `item11/${suffix}/derived.bin`;
    const derivedPut = await putLockedEvidenceObject({
      bucket,
      key: derivedKey,
      body: Buffer.from("actual-derived-bytes"),
      contentType: "application/octet-stream",
      retainUntil: new Date(Date.now() + 86_400_000),
      legalHold: false,
    });

    const [der] = await db
      .insert(evidenceDerivedObjects)
      .values({
        parentEvidenceId: evidenceId,
        kind: "preview",
        description: "Tampered hash derived object",
        objectKey: derivedKey,
        objectVersionId: derivedPut.versionId,
        mimeType: "application/octet-stream",
        byteSize: 20,
        sha256: "f".repeat(64),
        createdBy: userId,
      })
      .returning();
    derivedId = der!.id;
  });

  afterAll(async () => {
    clearActingUser();
  });

  it("blocks DELETE and column-tampering UPDATE on protected tables for ir_app", async () => {
    const appPool = new Pool({ connectionString: process.env.DATABASE_URL });
    try {
      await expect(
        appPool.query("DELETE FROM evidence_items WHERE id = $1", [evidenceId])
      ).rejects.toThrow(/permission denied/i);

      await expect(
        appPool.query("DELETE FROM evidence_derived_objects WHERE id = $1", [derivedId])
      ).rejects.toThrow(/permission denied/i);

      await expect(
        appPool.query("DELETE FROM incidents WHERE id = $1", [incidentId])
      ).rejects.toThrow(/permission denied/i);

      await expect(
        appPool.query("DELETE FROM reports WHERE incident_id = $1", [incidentId])
      ).rejects.toThrow(/permission denied/i);

      await expect(
        appPool.query(
          "UPDATE evidence_items SET sha256_server = $1 WHERE id = $2",
          ["0".repeat(64), evidenceId]
        )
      ).rejects.toThrow(/permission denied/i);
    } finally {
      await appPool.end();
    }
  });

  it("reads recorded objectVersionId, checks custody & audit hashes, and verifies derived objects", async () => {
    await actAsUser(userId);
    const res = await verifyIntegrityPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/verify-integrity`, {
        method: "POST",
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(res.status).toBe(200);
    const data = await res.json();

    // Primary evidence must be OK because it reads v1 via objectVersionId, not latest v2
    const evCheck = data.evidenceResults.find(
      (r: { evidenceId: string }) => r.evidenceId === evidenceId
    );
    expect(evCheck).toBeTruthy();
    expect(evCheck.status).toBe("ok");

    // Derived object has mismatched hash -> derivedResults detects mismatch and overallValid is false
    expect(Array.isArray(data.derivedResults)).toBe(true);
    const derCheck = data.derivedResults.find(
      (r: { derivedId: string }) => r.derivedId === derivedId
    );
    expect(derCheck).toBeTruthy();
    expect(derCheck.status).toBe("mismatch");
    expect(data.overallValid).toBe(false);
  });
});
