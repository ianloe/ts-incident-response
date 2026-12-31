import { NextResponse } from "next/server";
import { db } from "@/db";
import { evidenceItems, evidenceScanResults } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { getEvidenceObjectBytes } from "@/lib/s3";
import { scanBufferWithClamAv } from "@/lib/malware-scan";
import { appendAuditLog } from "@/lib/audit";

export async function POST(
  _req: Request,
  context: { params: Promise<{ evidenceId: string }> }
) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { evidenceId } = await context.params;
  const [item] = await db
    .select()
    .from(evidenceItems)
    .where(eq(evidenceItems.id, evidenceId))
    .limit(1);

  if (!item || !item.objectKey) {
    return NextResponse.json({ error: "Digital evidence item not found" }, { status: 404 });
  }

  const authz = await requireIncidentCapability(user.id, item.incidentId, "evidence:collect");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
  const bytes = await getEvidenceObjectBytes(bucket, item.objectKey, item.objectVersionId);
  const scan = await scanBufferWithClamAv(bytes);

  const [recorded] = await db
    .insert(evidenceScanResults)
    .values({
      evidenceId: item.id,
      scanStatus: scan.status,
      detail: scan.detail,
      scannedBy: user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: item.incidentId,
    actorId: user.id,
    action: "evidence.rescanned",
    targetType: "evidence",
    targetId: item.id,
    payload: {
      scanStatus: scan.status,
      detail: scan.detail,
      scanResultId: recorded!.id,
    },
  });

  return NextResponse.json({
    evidenceId: item.id,
    scanStatus: scan.status,
    detail: scan.detail,
    scannedAt: recorded!.scannedAt,
  });
}
