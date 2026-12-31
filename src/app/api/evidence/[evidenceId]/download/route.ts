import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { custodyEvents, evidenceItems, evidenceScanResults } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { isTlpBlockedForRole, requireIncidentCapability } from "@/lib/rbac";
import { getEvidenceObjectBytes } from "@/lib/s3";
import { appendAuditLog } from "@/lib/audit";

const downloadSchema = z.object({
  purpose: z.string().trim().min(3).max(500),
});

export async function POST(
  req: Request,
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

  if (!item) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const authz = await requireIncidentCapability(user.id, item.incidentId, "evidence:download");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  if (isTlpBlockedForRole(authz.effectiveRole, item.tlpLevel)) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const body = await req.json().catch(() => null);
  const parsed = downloadSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "A stated download purpose (minimum 3 characters) is required." },
      { status: 400 }
    );
  }

  if (!item.objectKey) {
    return NextResponse.json(
      { error: "No digital file attached to this evidence item" },
      { status: 400 }
    );
  }

  const [latestScan] = await db
    .select({ scanStatus: evidenceScanResults.scanStatus })
    .from(evidenceScanResults)
    .where(eq(evidenceScanResults.evidenceId, item.id))
    .orderBy(desc(evidenceScanResults.scannedAt))
    .limit(1);

  const effectiveScanStatus = latestScan?.scanStatus ?? item.scanStatus;
  if (effectiveScanStatus !== "clean") {
    return NextResponse.json(
      {
        error:
          "Evidence file is quarantined pending malware scan and cannot be downloaded.",
        scanStatus: effectiveScanStatus,
      },
      { status: 423 }
    );
  }

  const purpose = parsed.data.purpose;

  const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
  const bytes = await getEvidenceObjectBytes(bucket, item.objectKey);

  await db.insert(custodyEvents).values({
    evidenceId: item.id,
    action: "download",
    actorId: user.id,
    purpose,
    sha256AtEvent: item.sha256Server,
  });

  await appendAuditLog({
    incidentId: item.incidentId,
    actorId: user.id,
    action: "evidence.downloaded",
    targetType: "evidence",
    targetId: item.id,
    payload: { tagNumber: item.tagNumber, purpose },
  });

  const safeFilename = (item.originalFilename ?? `${item.tagNumber}.bin`).replace(
    /[^a-zA-Z0-9._-]/g,
    "_"
  );

  return new NextResponse(new Uint8Array(bytes), {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${safeFilename}"`,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cache-Control": "no-store",
    },
  });
}
