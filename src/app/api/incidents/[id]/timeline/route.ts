import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { auditLog, timelineEntries, users } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const createTimelineSchema = z.object({
  summary: z.string().min(3).max(300),
  details: z.string().max(4000).default(""),
  category: z.string().min(2).max(50).default("observation"),
  eventTime: z.string().datetime(),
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

  const manual = await db
    .select({
      id: timelineEntries.id,
      source: timelineEntries.source,
      category: timelineEntries.category,
      summary: timelineEntries.summary,
      details: timelineEntries.details,
      eventTime: timelineEntries.eventTime,
      entryTime: timelineEntries.entryTime,
      actorName: users.displayName,
    })
    .from(timelineEntries)
    .leftJoin(users, eq(timelineEntries.actorId, users.id))
    .where(eq(timelineEntries.incidentId, id));

  const systemRows = await db
    .select({
      id: auditLog.id,
      action: auditLog.action,
      targetType: auditLog.targetType,
      payloadJson: auditLog.payloadJson,
      createdAt: auditLog.createdAt,
      actorName: users.displayName,
    })
    .from(auditLog)
    .leftJoin(users, eq(auditLog.actorId, users.id))
    .where(eq(auditLog.incidentId, id))
    .orderBy(desc(auditLog.seq));

  const unified = [
    ...manual.map((m) => ({
      id: m.id,
      source: m.source,
      category: m.category,
      summary: m.summary,
      details: m.details,
      eventTime: m.eventTime.toISOString(),
      entryTime: m.entryTime.toISOString(),
      actorName: m.actorName ?? "Responder",
    })),
    ...systemRows.map((s) => ({
      id: s.id,
      source: "system",
      category: s.targetType,
      summary: s.action,
      details: JSON.stringify(s.payloadJson),
      eventTime: s.createdAt.toISOString(),
      entryTime: s.createdAt.toISOString(),
      actorName: s.actorName ?? "System",
    })),
  ].sort((a, b) => new Date(b.eventTime).getTime() - new Date(a.eventTime).getTime());

  return NextResponse.json({ entries: unified });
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
  const parsed = createTimelineSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid timeline entry" }, { status: 400 });
  }

  const [created] = await db
    .insert(timelineEntries)
    .values({
      incidentId: id,
      source: "manual",
      category: parsed.data.category,
      summary: parsed.data.summary.trim(),
      details: parsed.data.details.trim(),
      eventTime: new Date(parsed.data.eventTime),
      actorId: user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "timeline.entry_added",
    targetType: "timeline",
    targetId: created!.id,
    payload: { eventTime: parsed.data.eventTime },
  });

  return NextResponse.json({ entry: created }, { status: 201 });
}
