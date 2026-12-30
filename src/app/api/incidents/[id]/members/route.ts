import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { incidentMemberships, users } from "@/db/schema";
import { and, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const assignMemberSchema = z.object({
  userId: z.string().uuid(),
  role: z.enum([
    "administrator",
    "incident_commander",
    "responder",
    "evidence_custodian",
    "scribe",
    "legal_privacy",
    "communications",
    "executive",
    "external_party",
  ]),
  expiresAt: z.string().datetime().nullable().optional(),
});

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
  const authz = await requireIncidentCapability(user.id, id, "incident:assign_team");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = assignMemberSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid member assignment" }, { status: 400 });
  }

  const [targetUser] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(eq(users.id, parsed.data.userId), eq(users.isActive, true)))
    .limit(1);
  if (!targetUser) {
    return NextResponse.json({ error: "Target user not found" }, { status: 404 });
  }

  const expiresAt = parsed.data.expiresAt ? new Date(parsed.data.expiresAt) : null;
  const [membership] = await db
    .insert(incidentMemberships)
    .values({
      incidentId: id,
      userId: parsed.data.userId,
      role: parsed.data.role,
      expiresAt,
      grantedBy: user.id,
    })
    .onConflictDoUpdate({
      target: [incidentMemberships.incidentId, incidentMemberships.userId],
      set: {
        role: parsed.data.role,
        expiresAt,
        grantedBy: user.id,
      },
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "incident.member_assigned",
    targetType: "user",
    targetId: parsed.data.userId,
    payload: { role: parsed.data.role, expiresAt: expiresAt?.toISOString() ?? null },
  });

  return NextResponse.json({ membership }, { status: 201 });
}

export async function DELETE(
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
  const authz = await requireIncidentCapability(user.id, id, "incident:assign_team");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const url = new URL(req.url);
  const targetUserId = url.searchParams.get("userId");
  if (!targetUserId) {
    return NextResponse.json({ error: "userId query parameter required" }, { status: 400 });
  }

  await db
    .delete(incidentMemberships)
    .where(
      and(
        eq(incidentMemberships.incidentId, id),
        eq(incidentMemberships.userId, targetUserId)
      )
    );

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "incident.member_removed",
    targetType: "user",
    targetId: targetUserId,
  });

  return NextResponse.json({ ok: true });
}
