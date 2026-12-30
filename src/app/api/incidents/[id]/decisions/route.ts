import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { decisions, users } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const decisionSchema = z.object({
  decision: z.string().min(3).max(500),
  rationale: z.string().min(3).max(2000),
  knownAtTheTime: z.string().min(3).max(2000),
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

  const rows = await db
    .select({
      id: decisions.id,
      decision: decisions.decision,
      rationale: decisions.rationale,
      knownAtTheTime: decisions.knownAtTheTime,
      approvedByName: users.displayName,
      decidedAt: decisions.decidedAt,
    })
    .from(decisions)
    .innerJoin(users, eq(decisions.approvedBy, users.id))
    .where(eq(decisions.incidentId, id))
    .orderBy(desc(decisions.decidedAt));

  return NextResponse.json({ decisions: rows });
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
  const parsed = decisionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid decision log entry" }, { status: 400 });
  }

  const [created] = await db
    .insert(decisions)
    .values({
      incidentId: id,
      decision: parsed.data.decision.trim(),
      rationale: parsed.data.rationale.trim(),
      knownAtTheTime: parsed.data.knownAtTheTime.trim(),
      approvedBy: user.id,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "decision.recorded",
    targetType: "decision",
    targetId: created!.id,
  });

  return NextResponse.json({ decision: created }, { status: 201 });
}
