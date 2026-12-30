import { NextResponse } from "next/server";
import { db } from "@/db";
import { evidenceItems } from "@/db/schema";
import { eq } from "drizzle-orm";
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

  const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
  const evidenceResults: Array<{
    evidenceId: string;
    tagNumber: string;
    status: "ok" | "mismatch" | "missing_object" | "physical_only";
    expectedSha256: string | null;
    actualSha256: string | null;
  }> = [];

  for (const item of items) {
    if (!item.objectKey) {
      evidenceResults.push({
        evidenceId: item.id,
        tagNumber: item.tagNumber,
        status: "physical_only",
        expectedSha256: null,
        actualSha256: null,
      });
      continue;
    }

    try {
      const bytes = await getEvidenceObjectBytes(bucket, item.objectKey);
      const actualSha256 = sha256Hex(bytes);
      const ok = actualSha256 === item.sha256Server;
      evidenceResults.push({
        evidenceId: item.id,
        tagNumber: item.tagNumber,
        status: ok ? "ok" : "mismatch",
        expectedSha256: item.sha256Server,
        actualSha256,
      });
    } catch {
      evidenceResults.push({
        evidenceId: item.id,
        tagNumber: item.tagNumber,
        status: "missing_object",
        expectedSha256: item.sha256Server,
        actualSha256: null,
      });
    }
  }

  const auditChain = await verifyAuditChain();
  const allEvidenceOk = evidenceResults.every(
    (r) => r.status === "ok" || r.status === "physical_only"
  );
  const overallValid = auditChain.valid && allEvidenceOk;

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "evidence.integrity_verified",
    targetType: "incident",
    targetId: id,
    payload: {
      overallValid,
      evidenceChecked: evidenceResults.length,
      auditEntriesChecked: auditChain.totalEntries,
    },
  });

  return NextResponse.json({
    overallValid,
    verifiedAtUtc: new Date().toISOString(),
    auditChain,
    evidenceResults,
    iso27037Notice:
      "Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.",
  });
}
