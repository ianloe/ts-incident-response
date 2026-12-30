import { NextResponse } from "next/server";
import { db } from "@/db";
import { custodyEvents, evidenceItems } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { getEvidenceObjectBytes } from "@/lib/s3";
import { appendAuditLog } from "@/lib/audit";

export async function GET(
  req: Request,
  context: { params: Promise<{ evidenceId: string }> }
) {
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

  const authz = await requireIncidentCapability(user.id, item.incidentId, "incident:view");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  if (!item.objectKey) {
    return NextResponse.json(
      { error: "No digital file attached to this evidence item" },
      { status: 400 }
    );
  }

  const url = new URL(req.url);
  const purpose = url.searchParams.get("purpose")?.trim() || "Evidence inspection download";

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
