import { NextResponse } from "next/server";
import { db } from "@/db";
import {
  auditLog,
  custodyEvents,
  evidenceDerivedObjects,
  evidenceItems,
} from "@/db/schema";
import { and, eq, inArray } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { getEvidenceObjectBytes } from "@/lib/s3";
import { sha256Hex } from "@/lib/crypto";
import { appendAuditLog, verifyAuditChain } from "@/lib/audit";

export async function POST(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "audit:verify");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const items = await db
    .select()
    .from(evidenceItems)
    .where(eq(evidenceItems.incidentId, id));

  const itemIds = items.map((i) => i.id);
  const [derivedRows, collectCustodyRows, collectAuditRows] =
    itemIds.length > 0
      ? await Promise.all([
          db
            .select()
            .from(evidenceDerivedObjects)
            .where(inArray(evidenceDerivedObjects.parentEvidenceId, itemIds)),
          db
            .select()
            .from(custodyEvents)
            .where(
              and(
                inArray(custodyEvents.evidenceId, itemIds),
                eq(custodyEvents.action, "collect")
              )
            ),
          db
            .select()
            .from(auditLog)
            .where(
              and(
                eq(auditLog.action, "evidence.collected"),
                inArray(auditLog.targetId, itemIds)
              )
            ),
        ])
      : [[], [], []];

  const custodyByEvidence = new Map(collectCustodyRows.map((c) => [c.evidenceId, c]));
  const auditByEvidence = new Map(collectAuditRows.map((a) => [a.targetId, a]));

  const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
  const evidenceResults: Array<{
    evidenceId: string;
    tagNumber: string;
    status: "ok" | "mismatch" | "missing_object" | "physical_only";
    expectedSha256: string | null;
    actualSha256: string | null;
    custodyMatch: boolean | null;
    auditMatch: boolean | null;
    objectVersionId: string | null;
  }> = [];

  for (const item of items) {
    if (!item.objectKey) {
      evidenceResults.push({
        evidenceId: item.id,
        tagNumber: item.tagNumber,
        status: "physical_only",
        expectedSha256: null,
        actualSha256: null,
        custodyMatch: null,
        auditMatch: null,
        objectVersionId: null,
      });
      continue;
    }

    try {
      const bytes = await getEvidenceObjectBytes(
        bucket,
        item.objectKey,
        item.objectVersionId
      );
      const actualSha256 = sha256Hex(bytes);
      const rowMatch = actualSha256 === item.sha256Server;
      const custodyEvent = custodyByEvidence.get(item.id);
      const custodyMatch = custodyEvent
        ? custodyEvent.sha256AtEvent === actualSha256
        : false;
      const auditEntry = auditByEvidence.get(item.id);
      const auditSha =
        auditEntry?.payloadJson && typeof auditEntry.payloadJson.sha256Server === "string"
          ? auditEntry.payloadJson.sha256Server
          : null;
      const auditMatch = auditSha ? auditSha === actualSha256 : false;

      const ok = rowMatch && custodyMatch && auditMatch;
      evidenceResults.push({
        evidenceId: item.id,
        tagNumber: item.tagNumber,
        status: ok ? "ok" : "mismatch",
        expectedSha256: item.sha256Server,
        actualSha256,
        custodyMatch,
        auditMatch,
        objectVersionId: item.objectVersionId ?? null,
      });
    } catch {
      evidenceResults.push({
        evidenceId: item.id,
        tagNumber: item.tagNumber,
        status: "missing_object",
        expectedSha256: item.sha256Server,
        actualSha256: null,
        custodyMatch: null,
        auditMatch: null,
        objectVersionId: item.objectVersionId ?? null,
      });
    }
  }

  const derivedResults: Array<{
    derivedId: string;
    parentEvidenceId: string;
    status: "ok" | "mismatch" | "missing_object";
    expectedSha256: string;
    actualSha256: string | null;
    objectVersionId: string | null;
  }> = [];

  for (const der of derivedRows) {
    try {
      const bytes = await getEvidenceObjectBytes(
        bucket,
        der.objectKey,
        der.objectVersionId
      );
      const actualSha256 = sha256Hex(bytes);
      derivedResults.push({
        derivedId: der.id,
        parentEvidenceId: der.parentEvidenceId,
        status: actualSha256 === der.sha256 ? "ok" : "mismatch",
        expectedSha256: der.sha256,
        actualSha256,
        objectVersionId: der.objectVersionId ?? null,
      });
    } catch {
      derivedResults.push({
        derivedId: der.id,
        parentEvidenceId: der.parentEvidenceId,
        status: "missing_object",
        expectedSha256: der.sha256,
        actualSha256: null,
        objectVersionId: der.objectVersionId ?? null,
      });
    }
  }

  const auditChain = await verifyAuditChain();
  const allEvidenceOk = evidenceResults.every(
    (r) => r.status === "ok" || r.status === "physical_only"
  );
  const allDerivedOk = derivedResults.every((r) => r.status === "ok");
  const overallValid = auditChain.valid && allEvidenceOk && allDerivedOk;

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "evidence.integrity_verified",
    targetType: "incident",
    targetId: id,
    payload: {
      overallValid,
      evidenceChecked: evidenceResults.length,
      derivedChecked: derivedResults.length,
      auditEntriesChecked: auditChain.totalEntries,
    },
  });

  return NextResponse.json({
    overallValid,
    verifiedAtUtc: new Date().toISOString(),
    auditChain,
    evidenceResults,
    derivedResults,
    iso27037Notice:
      "Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.",
  });
}
