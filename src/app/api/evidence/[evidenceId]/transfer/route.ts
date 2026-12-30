import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { custodyEvents, evidenceItems, users } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, isReauthFresh, verifyCsrfOrigin, verifyPassword } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const transferSchema = z.discriminatedUnion("stage", [
  z.object({
    stage: z.literal("request"),
    recipientId: z.string().uuid(),
    purpose: z.string().min(3).max(500),
  }),
  z.object({
    stage: z.literal("accept"),
    purpose: z.string().min(3).max(500),
    password: z.string().optional(),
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

  const body = await req.json().catch(() => null);
  const parsed = transferSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid custody transfer payload" }, { status: 400 });
  }

  if (parsed.data.stage === "request") {
    const authz = await requireIncidentCapability(
      user.id,
      item.incidentId,
      "evidence:custody_transfer"
    );
    if ("error" in authz) {
      return NextResponse.json(
        { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
        { status: authz.error === "not_found" ? 404 : 403 }
      );
    }

    await db.insert(custodyEvents).values({
      evidenceId: item.id,
      action: "transfer_requested",
      actorId: user.id,
      recipientId: parsed.data.recipientId,
      purpose: parsed.data.purpose,
      sha256AtEvent: item.sha256Server,
    });

    await appendAuditLog({
      incidentId: item.incidentId,
      actorId: user.id,
      action: "evidence.custody_transfer_requested",
      targetType: "evidence",
      targetId: item.id,
      payload: { recipientId: parsed.data.recipientId, purpose: parsed.data.purpose },
    });

    return NextResponse.json({ ok: true, stage: "requested" });
  }

  // Stage: accept — recipient must be assigned to the incident and re-authenticate
  const viewAuthz = await requireIncidentCapability(user.id, item.incidentId, "incident:view");
  if ("error" in viewAuthz) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  let reauthOk = isReauthFresh(user.reauthVerifiedAt);
  if (!reauthOk && parsed.data.password) {
    const [dbUser] = await db
      .select({ passwordHash: users.passwordHash })
      .from(users)
      .where(eq(users.id, user.id))
      .limit(1);
    if (dbUser?.passwordHash) {
      reauthOk = await verifyPassword(dbUser.passwordHash, parsed.data.password);
    }
  }

  if (!reauthOk) {
    return NextResponse.json(
      { error: "Re-authentication required to accept custody transfer.", reauthRequired: true },
      { status: 401 }
    );
  }

  const now = new Date();
  await db.transaction(async (tx) => {
    await tx
      .update(evidenceItems)
      .set({ currentCustodianId: user.id, version: item.version + 1 })
      .where(eq(evidenceItems.id, item.id));

    await tx.insert(custodyEvents).values({
      evidenceId: item.id,
      action: "transfer_accepted",
      actorId: user.id,
      recipientId: user.id,
      recipientReauthAt: now,
      purpose: parsed.data.purpose,
      sha256AtEvent: item.sha256Server,
      occurredAt: now,
    });
  });

  await appendAuditLog({
    incidentId: item.incidentId,
    actorId: user.id,
    action: "evidence.custody_transfer_accepted",
    targetType: "evidence",
    targetId: item.id,
    payload: { newCustodianId: user.id, purpose: parsed.data.purpose },
  });

  return NextResponse.json({ ok: true, stage: "accepted", newCustodianId: user.id });
}
