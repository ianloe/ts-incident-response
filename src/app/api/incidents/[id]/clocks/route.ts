import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { regulatoryClocks, regulatoryTemplates, users } from "@/db/schema";
import { and, asc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const startClockSchema = z.object({
  templateCode: z.string().min(2),
  triggerEvent: z.string().min(3).max(300),
  startedAt: z.string().datetime().optional(),
  ownerId: z.string().uuid().optional(),
});

const submitClockSchema = z.object({
  clockId: z.string().uuid(),
  submissionReference: z.string().min(2).max(200),
  submissionEvidenceId: z.string().uuid().optional(),
});

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const { id } = await context.params;
  const authz = await requireIncidentCapability(user.id, id, "incident:view");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const clocks = await db
    .select({
      clock: regulatoryClocks,
      ownerName: users.displayName,
    })
    .from(regulatoryClocks)
    .leftJoin(users, eq(regulatoryClocks.ownerId, users.id))
    .where(eq(regulatoryClocks.incidentId, id))
    .orderBy(asc(regulatoryClocks.deadlineAt));

  return NextResponse.json({
    serverTimeUtc: new Date().toISOString(),
    clocks: clocks.map((c) => ({ ...c.clock, ownerName: c.ownerName })),
  });
}

export async function POST(
  req: Request,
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
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = startClockSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid regulatory clock payload" }, { status: 400 });
  }

  const [tpl] = await db
    .select()
    .from(regulatoryTemplates)
    .where(eq(regulatoryTemplates.code, parsed.data.templateCode))
    .limit(1);

  if (!tpl) {
    return NextResponse.json({ error: "Regulatory template not found" }, { status: 404 });
  }

  const startedAt = parsed.data.startedAt ? new Date(parsed.data.startedAt) : new Date();
  const totalMs = tpl.deadlineHours * 3_600_000;
  const deadlineAt = new Date(startedAt.getTime() + totalMs);
  const amberAt = new Date(startedAt.getTime() + (totalMs * tpl.amberThresholdPct) / 100);
  const redAt = new Date(startedAt.getTime() + (totalMs * tpl.redThresholdPct) / 100);

  const [created] = await db
    .insert(regulatoryClocks)
    .values({
      incidentId: id,
      templateId: tpl.id,
      title: tpl.name,
      triggerEvent: parsed.data.triggerEvent.trim(),
      startedAt,
      deadlineAt,
      amberAt,
      redAt,
      ownerId: parsed.data.ownerId ?? user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "regulatory.clock_started",
    targetType: "regulatory_clock",
    targetId: created!.id,
    payload: { templateCode: tpl.code, deadlineAt: deadlineAt.toISOString() },
  });

  return NextResponse.json({ clock: created }, { status: 201 });
}

export async function PATCH(
  req: Request,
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
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = submitClockSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid submission payload" }, { status: 400 });
  }

  const now = new Date();
  const [updated] = await db
    .update(regulatoryClocks)
    .set({
      submittedAt: now,
      submissionReference: parsed.data.submissionReference.trim(),
      submissionEvidenceId: parsed.data.submissionEvidenceId ?? null,
    })
    .where(
      and(
        eq(regulatoryClocks.id, parsed.data.clockId),
        eq(regulatoryClocks.incidentId, id)
      )
    )
    .returning();

  if (!updated) {
    return NextResponse.json({ error: "Clock not found" }, { status: 404 });
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "regulatory.submitted",
    targetType: "regulatory_clock",
    targetId: updated.id,
    payload: { submissionReference: updated.submissionReference },
  });

  return NextResponse.json({ clock: updated });
}
