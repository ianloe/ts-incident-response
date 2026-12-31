import { NextResponse } from "next/server";
import { db } from "@/db";
import { custodyEvents, evidenceItems, users } from "@/db/schema";
import { eq, inArray } from "drizzle-orm";
import { getCurrentUser } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { getEvidenceObjectBytes } from "@/lib/s3";
import { buildEvidenceExportBundle } from "@/lib/export-bundle";
import { appendAuditLog } from "@/lib/audit";

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "evidence:export");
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
  const bundleFiles = [];
  for (const item of items) {
    if (!item.objectKey || !item.sha256Server) continue;
    const bytes = await getEvidenceObjectBytes(bucket, item.objectKey);
    bundleFiles.push({
      id: item.id,
      tagNumber: item.tagNumber,
      filename: item.originalFilename ?? `${item.tagNumber}.bin`,
      sha256Expected: item.sha256Server,
      bytes,
    });

    await db.insert(custodyEvents).values({
      evidenceId: item.id,
      action: "export",
      actorId: user.id,
      purpose: "Evidence export bundle generation",
      sha256AtEvent: item.sha256Server,
    });
  }

  const itemIds = items.map((i) => i.id);
  const custodyLedger =
    itemIds.length > 0
      ? await db
          .select({
            id: custodyEvents.id,
            evidenceId: custodyEvents.evidenceId,
            action: custodyEvents.action,
            actorName: users.displayName,
            purpose: custodyEvents.purpose,
            sha256AtEvent: custodyEvents.sha256AtEvent,
            occurredAt: custodyEvents.occurredAt,
          })
          .from(custodyEvents)
          .innerJoin(users, eq(custodyEvents.actorId, users.id))
          .where(inArray(custodyEvents.evidenceId, itemIds))
      : [];

  const { zipBuffer, bundleSha256 } = await buildEvidenceExportBundle({
    incidentRef: authz.incident.referenceCode,
    tlpLevel: authz.incident.tlpLevel,
    evidence: bundleFiles,
    custodyLedger,
  });

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "evidence.bundle_exported",
    targetType: "incident",
    targetId: id,
    payload: { fileCount: bundleFiles.length, bundleSha256 },
  });

  return new NextResponse(new Uint8Array(zipBuffer), {
    status: 200,
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": `attachment; filename="${authz.incident.referenceCode}-evidence-bundle.zip"`,
      "X-Bundle-SHA256": bundleSha256,
      "Cache-Control": "no-store",
    },
  });
}
