import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { regulatoryTemplates } from "@/db/schema";
import { asc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { appendAuditLog } from "@/lib/audit";

const updateTemplateSchema = z.object({
  id: z.string().uuid(),
  name: z.string().min(3).max(200).optional(),
  deadlineHours: z.number().int().min(1).max(8760).optional(),
  amberThresholdPct: z.number().int().min(10).max(95).optional(),
  redThresholdPct: z.number().int().min(20).max(99).optional(),
  sourceUrl: z.string().url().optional(),
  lastVerifiedDate: z.string().min(8).max(20).optional(),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const templates = await db
    .select()
    .from(regulatoryTemplates)
    .orderBy(asc(regulatoryTemplates.deadlineHours));

  return NextResponse.json({ templates });
}

export async function PATCH(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator" && user.orgRole !== "legal_privacy") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = updateTemplateSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid template update" }, { status: 400 });
  }

  const updates: Partial<typeof regulatoryTemplates.$inferInsert> = {
    updatedAt: new Date(),
  };
  if (parsed.data.name !== undefined) updates.name = parsed.data.name;
  if (parsed.data.deadlineHours !== undefined) updates.deadlineHours = parsed.data.deadlineHours;
  if (parsed.data.amberThresholdPct !== undefined) updates.amberThresholdPct = parsed.data.amberThresholdPct;
  if (parsed.data.redThresholdPct !== undefined) updates.redThresholdPct = parsed.data.redThresholdPct;
  if (parsed.data.sourceUrl !== undefined) updates.sourceUrl = parsed.data.sourceUrl;
  if (parsed.data.lastVerifiedDate !== undefined) updates.lastVerifiedDate = parsed.data.lastVerifiedDate;

  const [updated] = await db
    .update(regulatoryTemplates)
    .set(updates)
    .where(eq(regulatoryTemplates.id, parsed.data.id))
    .returning();

  if (!updated) {
    return NextResponse.json({ error: "Template not found" }, { status: 404 });
  }

  await appendAuditLog({
    actorId: user.id,
    action: "regulatory.template_updated",
    targetType: "regulatory_template",
    targetId: updated.id,
  });

  return NextResponse.json({ template: updated });
}
