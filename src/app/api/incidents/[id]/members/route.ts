import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { incidentMemberships, memberRoleApprovals, users } from "@/db/schema";
import { and, desc, eq, gt, isNull, or, sql } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { OrgRole, requireIncidentCapability, roleHasCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

function isEvidenceRole(role: OrgRole): boolean {
  return (
    roleHasCapability(role, "evidence:collect") ||
    roleHasCapability(role, "evidence:custody_transfer") ||
    roleHasCapability(role, "evidence:legal_hold") ||
    roleHasCapability(role, "evidence:download") ||
    roleHasCapability(role, "evidence:export")
  );
}

async function countActiveCommanders(incidentId: string): Promise<number> {
  const now = new Date();
  const [row] = await db
    .select({ count: sql<number>`count(*)::int` })
    .from(incidentMemberships)
    .where(
      and(
        eq(incidentMemberships.incidentId, incidentId),
        eq(incidentMemberships.role, "incident_commander"),
        or(isNull(incidentMemberships.expiresAt), gt(incidentMemberships.expiresAt, now))
      )
    );
  return row?.count ?? 0;
}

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

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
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

  const pendingApprovals = await db
    .select({
      id: memberRoleApprovals.id,
      targetUserId: memberRoleApprovals.targetUserId,
      targetName: users.displayName,
      targetEmail: users.email,
      requestedRole: memberRoleApprovals.requestedRole,
      requestedBy: memberRoleApprovals.requestedBy,
      expiresAt: memberRoleApprovals.expiresAt,
      createdAt: memberRoleApprovals.createdAt,
    })
    .from(memberRoleApprovals)
    .innerJoin(users, eq(memberRoleApprovals.targetUserId, users.id))
    .where(
      and(
        eq(memberRoleApprovals.incidentId, id),
        eq(memberRoleApprovals.status, "pending")
      )
    )
    .orderBy(desc(memberRoleApprovals.createdAt));

  return NextResponse.json({ pendingApprovals });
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

  if (parsed.data.userId === user.id) {
    return NextResponse.json(
      { error: "You cannot change your own incident role." },
      { status: 403 }
    );
  }

  const [targetUser] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(eq(users.id, parsed.data.userId), eq(users.isActive, true)))
    .limit(1);
  if (!targetUser) {
    return NextResponse.json({ error: "Target user not found" }, { status: 404 });
  }

  const [existingMembership] = await db
    .select()
    .from(incidentMemberships)
    .where(
      and(
        eq(incidentMemberships.incidentId, id),
        eq(incidentMemberships.userId, parsed.data.userId)
      )
    )
    .limit(1);

  if (
    existingMembership?.role === "incident_commander" &&
    parsed.data.role !== "incident_commander"
  ) {
    const icCount = await countActiveCommanders(id);
    if (icCount <= 1) {
      return NextResponse.json(
        { error: "Cannot downgrade the last incident commander." },
        { status: 409 }
      );
    }
  }

  const expiresAt = parsed.data.expiresAt ? new Date(parsed.data.expiresAt) : null;

  if (authz.effectiveRole === "administrator" && isEvidenceRole(parsed.data.role)) {
    const [approval] = await db
      .insert(memberRoleApprovals)
      .values({
        incidentId: id,
        targetUserId: parsed.data.userId,
        requestedRole: parsed.data.role,
        expiresAt,
        requestedBy: user.id,
        status: "pending",
      })
      .returning();

    await appendAuditLog({
      incidentId: id,
      actorId: user.id,
      action: "incident.member_role_approval_requested",
      targetType: "user",
      targetId: parsed.data.userId,
      payload: {
        approvalId: approval!.id,
        requestedRole: parsed.data.role,
        expiresAt: expiresAt?.toISOString() ?? null,
      },
    });

    return NextResponse.json({ status: "pending_approval", approval }, { status: 202 });
  }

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

  if (targetUserId === user.id) {
    return NextResponse.json(
      { error: "You cannot remove or change your own incident role." },
      { status: 403 }
    );
  }

  const [existingMembership] = await db
    .select()
    .from(incidentMemberships)
    .where(
      and(
        eq(incidentMemberships.incidentId, id),
        eq(incidentMemberships.userId, targetUserId)
      )
    )
    .limit(1);

  if (existingMembership?.role === "incident_commander") {
    const icCount = await countActiveCommanders(id);
    if (icCount <= 1) {
      return NextResponse.json(
        { error: "Cannot remove the last incident commander." },
        { status: 409 }
      );
    }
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

const approvalDecisionSchema = z.object({
  approvalId: z.string().uuid(),
  decision: z.enum(["approve", "reject"]),
});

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
  const authz = await requireIncidentCapability(user.id, id, "incident:assign_team");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = approvalDecisionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid approval payload" }, { status: 400 });
  }

  const [approval] = await db
    .select()
    .from(memberRoleApprovals)
    .where(
      and(
        eq(memberRoleApprovals.id, parsed.data.approvalId),
        eq(memberRoleApprovals.incidentId, id),
        eq(memberRoleApprovals.status, "pending")
      )
    )
    .limit(1);

  if (!approval) {
    return NextResponse.json({ error: "Pending role approval not found" }, { status: 404 });
  }

  if (approval.requestedBy === user.id || approval.targetUserId === user.id) {
    return NextResponse.json(
      { error: "A second authorised person must approve or reject this role assignment." },
      { status: 403 }
    );
  }

  const now = new Date();
  if (parsed.data.decision === "reject") {
    const [rejected] = await db
      .update(memberRoleApprovals)
      .set({ status: "rejected", approvedBy: user.id, resolvedAt: now })
      .where(eq(memberRoleApprovals.id, approval.id))
      .returning();

    await appendAuditLog({
      incidentId: id,
      actorId: user.id,
      action: "incident.member_role_approval_rejected",
      targetType: "user",
      targetId: approval.targetUserId,
      payload: { approvalId: approval.id, requestedRole: approval.requestedRole },
    });

    return NextResponse.json({ approval: rejected });
  }

  const [existing] = await db
    .select()
    .from(incidentMemberships)
    .where(
      and(
        eq(incidentMemberships.incidentId, id),
        eq(incidentMemberships.userId, approval.targetUserId)
      )
    )
    .limit(1);

  if (
    existing?.role === "incident_commander" &&
    approval.requestedRole !== "incident_commander"
  ) {
    const icCount = await countActiveCommanders(id);
    if (icCount <= 1) {
      return NextResponse.json(
        { error: "Cannot downgrade the last incident commander." },
        { status: 409 }
      );
    }
  }

  const result = await db.transaction(async (tx) => {
    const [approved] = await tx
      .update(memberRoleApprovals)
      .set({ status: "approved", approvedBy: user.id, resolvedAt: now })
      .where(eq(memberRoleApprovals.id, approval.id))
      .returning();

    const [membership] = await tx
      .insert(incidentMemberships)
      .values({
        incidentId: id,
        userId: approval.targetUserId,
        role: approval.requestedRole,
        expiresAt: approval.expiresAt,
        grantedBy: approval.requestedBy,
      })
      .onConflictDoUpdate({
        target: [incidentMemberships.incidentId, incidentMemberships.userId],
        set: {
          role: approval.requestedRole,
          expiresAt: approval.expiresAt,
          grantedBy: approval.requestedBy,
        },
      })
      .returning();

    return { approved, membership };
  });

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "incident.member_role_approval_approved",
    targetType: "user",
    targetId: approval.targetUserId,
    payload: {
      approvalId: approval.id,
      role: approval.requestedRole,
      requestedBy: approval.requestedBy,
    },
  });

  return NextResponse.json(result);
}
