import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { custodyEvents, evidenceDisposalRequests, evidenceItems } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const disposalSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("request"),
    reason: z.string().min(5).max(500),
  }),
  z.object({
    action: z.literal("approve"),
    requestId: z.string().uuid(),
  }),
]);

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

  if (item.legalHold) {
    return NextResponse.json(
      { error: "Cannot dispose evidence while Legal Hold is active." },
      { status: 409 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = disposalSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid disposal payload" }, { status: 400 });
  }

  if (parsed.data.action === "request") {
    const [created] = await db
      .insert(evidenceDisposalRequests)
      .values({
        evidenceId: item.id,
        requestedBy: user.id,
        reason: parsed.data.reason,
        status: "pending",
      })
      .returning();

    await appendAuditLog({
      incidentId: item.incidentId,
      actorId: user.id,
      action: "evidence.disposal_requested",
      targetType: "evidence_disposal",
      targetId: created!.id,
      payload: { evidenceId: item.id, reason: parsed.data.reason },
    });

    return NextResponse.json({ disposalRequest: created }, { status: 201 });
  }

  const [disposal] = await db
    .select()
    .from(evidenceDisposalRequests)
    .where(eq(evidenceDisposalRequests.id, parsed.data.requestId))
    .limit(1);

  if (!disposal || disposal.evidenceId !== item.id) {
    return NextResponse.json({ error: "Disposal request not found" }, { status: 404 });
  }

  if (disposal.requestedBy === user.id || disposal.approver1Id === user.id) {
    return NextResponse.json(
      { error: "Two-person approval requires two distinct approvers different from the requester." },
      { status: 403 }
    );
  }

  const now = new Date();
  if (!disposal.approver1Id) {
    const [updated] = await db
      .update(evidenceDisposalRequests)
      .set({
        approver1Id: user.id,
        approver1At: now,
        status: "approved_one",
      })
      .where(eq(evidenceDisposalRequests.id, disposal.id))
      .returning();

    await appendAuditLog({
      incidentId: item.incidentId,
      actorId: user.id,
      action: "evidence.disposal_approved_first",
      targetType: "evidence_disposal",
      targetId: disposal.id,
    });

    return NextResponse.json({ disposalRequest: updated });
  }

  const [updated] = await db
    .update(evidenceDisposalRequests)
    .set({
      approver2Id: user.id,
      approver2At: now,
      status: "approved_two",
    })
    .where(eq(evidenceDisposalRequests.id, disposal.id))
    .returning();

  await db.insert(custodyEvents).values({
    evidenceId: item.id,
    action: "release",
    actorId: user.id,
    purpose: `Two-person disposal approved: ${disposal.reason}`,
    sha256AtEvent: item.sha256Server,
    occurredAt: now,
  });

  await appendAuditLog({
    incidentId: item.incidentId,
    actorId: user.id,
    action: "evidence.disposal_approved_final",
    targetType: "evidence_disposal",
    targetId: disposal.id,
  });

  return NextResponse.json({ disposalRequest: updated });
}
