import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { evidenceItems } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { setObjectLegalHold } from "@/lib/s3";
import { appendAuditLog } from "@/lib/audit";

const legalHoldSchema = z.object({
  legalHold: z.boolean(),
  reason: z.string().min(3).max(500),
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

  const authz = await requireIncidentCapability(user.id, item.incidentId, "evidence:legal_hold");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = legalHoldSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid legal hold payload" }, { status: 400 });
  }

  if (item.objectKey) {
    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    await setObjectLegalHold({
      bucket,
      key: item.objectKey,
      versionId: item.objectVersionId,
      enabled: parsed.data.legalHold,
    });
  }

  const [updated] = await db
    .update(evidenceItems)
    .set({ legalHold: parsed.data.legalHold, version: item.version + 1 })
    .where(eq(evidenceItems.id, item.id))
    .returning();

  await appendAuditLog({
    incidentId: item.incidentId,
    actorId: user.id,
    action: parsed.data.legalHold ? "evidence.legal_hold_enabled" : "evidence.legal_hold_released",
    targetType: "evidence",
    targetId: item.id,
    payload: { reason: parsed.data.reason },
  });

  return NextResponse.json({ evidence: updated });
}
