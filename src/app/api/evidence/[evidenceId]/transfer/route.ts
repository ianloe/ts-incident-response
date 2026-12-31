import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  authChallenges,
  custodyEvents,
  custodyTransferRequests,
  evidenceItems,
  incidentMemberships,
  users,
  webauthnCredentials,
} from "@/db/schema";
import { and, desc, eq, gt, isNull, or } from "drizzle-orm";
import { verifyAuthenticationResponse } from "@simplewebauthn/server";
import { getCurrentUser, verifyCsrfOrigin, verifyPassword } from "@/lib/auth";
import { requireIncidentCapability, roleHasCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";
import { checkIpRateLimitDb, checkRateLimitDb, extractClientIp } from "@/lib/rate-limit";

const transferSchema = z.discriminatedUnion("stage", [
  z.object({
    stage: z.literal("request"),
    recipientId: z.string().uuid(),
    purpose: z.string().min(3).max(500),
  }),
  z.object({
    stage: z.literal("accept"),
    purpose: z.string().min(3).max(500),
    password: z.string().min(1).optional(),
    webauthn: z
      .object({
        challengeId: z.string().uuid(),
        response: z.any(),
      })
      .optional(),
  }),
  z.object({
    stage: z.literal("reject"),
    reason: z.string().min(3).max(500).optional(),
  }),
  z.object({
    stage: z.literal("cancel"),
    reason: z.string().min(3).max(500).optional(),
  }),
]);

export async function GET(
  _req: Request,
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

  const requests = await db
    .select()
    .from(custodyTransferRequests)
    .where(eq(custodyTransferRequests.evidenceId, evidenceId))
    .orderBy(desc(custodyTransferRequests.createdAt));

  return NextResponse.json({ requests });
}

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

  const now = new Date();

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

    const recipientId = parsed.data.recipientId;
    if (recipientId === item.currentCustodianId) {
      return NextResponse.json(
        { error: "Recipient is already the current custodian." },
        { status: 400 }
      );
    }

    // Recipient must be an active, unexpired member of the incident with an evidence capability
    const [recipientRow] = await db
      .select({
        userId: users.id,
        isActive: users.isActive,
        role: incidentMemberships.role,
      })
      .from(incidentMemberships)
      .innerJoin(users, eq(incidentMemberships.userId, users.id))
      .where(
        and(
          eq(incidentMemberships.incidentId, item.incidentId),
          eq(incidentMemberships.userId, recipientId),
          eq(users.isActive, true),
          or(isNull(incidentMemberships.expiresAt), gt(incidentMemberships.expiresAt, now))
        )
      )
      .limit(1);

    if (!recipientRow) {
      return NextResponse.json(
        { error: "Recipient is not an active member of this incident." },
        { status: 403 }
      );
    }

    const hasEvidenceCap =
      roleHasCapability(recipientRow.role, "evidence:collect") ||
      roleHasCapability(recipientRow.role, "evidence:custody_transfer");
    if (!hasEvidenceCap) {
      return NextResponse.json(
        { error: "Recipient role does not permit holding evidence custody." },
        { status: 403 }
      );
    }

    // Allow only one pending request per evidence item
    const [existingPending] = await db
      .select()
      .from(custodyTransferRequests)
      .where(
        and(
          eq(custodyTransferRequests.evidenceId, item.id),
          eq(custodyTransferRequests.status, "pending")
        )
      )
      .limit(1);

    if (existingPending) {
      if (existingPending.expiresAt > now) {
        return NextResponse.json(
          { error: "A pending custody transfer request already exists for this item." },
          { status: 409 }
        );
      }
      await db
        .update(custodyTransferRequests)
        .set({ status: "expired", resolvedAt: now })
        .where(eq(custodyTransferRequests.id, existingPending.id));
    }

    const expiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000);
    const [createdReq] = await db
      .insert(custodyTransferRequests)
      .values({
        evidenceId: item.id,
        fromUserId: item.currentCustodianId,
        toUserId: recipientId,
        purpose: parsed.data.purpose.trim(),
        status: "pending",
        expiresAt,
      })
      .returning();

    await db.insert(custodyEvents).values({
      evidenceId: item.id,
      action: "transfer_requested",
      actorId: user.id,
      recipientId,
      purpose: parsed.data.purpose.trim(),
      sha256AtEvent: item.sha256Server,
    });

    await appendAuditLog({
      incidentId: item.incidentId,
      actorId: user.id,
      action: "evidence.custody_transfer_requested",
      targetType: "custody_transfer_request",
      targetId: createdReq!.id,
      payload: {
        evidenceId: item.id,
        recipientId,
        purpose: parsed.data.purpose.trim(),
        expiresAt: expiresAt.toISOString(),
      },
    });

    return NextResponse.json({ ok: true, stage: "requested", request: createdReq });
  }

  // Locate pending request for accept / reject / cancel
  const [pending] = await db
    .select()
    .from(custodyTransferRequests)
    .where(
      and(
        eq(custodyTransferRequests.evidenceId, item.id),
        eq(custodyTransferRequests.status, "pending")
      )
    )
    .orderBy(desc(custodyTransferRequests.createdAt))
    .limit(1);

  if (!pending) {
    return NextResponse.json(
      { error: "No pending custody transfer request found for this item." },
      { status: 404 }
    );
  }

  if (pending.expiresAt <= now) {
    await db
      .update(custodyTransferRequests)
      .set({ status: "expired", resolvedAt: now })
      .where(and(eq(custodyTransferRequests.id, pending.id), eq(custodyTransferRequests.status, "pending")));
    return NextResponse.json(
      { error: "Custody transfer request has expired." },
      { status: 410 }
    );
  }

  if (parsed.data.stage === "cancel") {
    const canCancel =
      pending.fromUserId === user.id || item.currentCustodianId === user.id;
    if (!canCancel) {
      return NextResponse.json(
        { error: "Only the requester or current custodian may cancel this transfer." },
        { status: 403 }
      );
    }

    await db
      .update(custodyTransferRequests)
      .set({ status: "cancelled", resolvedAt: now })
      .where(and(eq(custodyTransferRequests.id, pending.id), eq(custodyTransferRequests.status, "pending")));

    await appendAuditLog({
      incidentId: item.incidentId,
      actorId: user.id,
      action: "evidence.custody_transfer_cancelled",
      targetType: "custody_transfer_request",
      targetId: pending.id,
      payload: { reason: parsed.data.reason ?? "Cancelled" },
    });

    return NextResponse.json({ ok: true, stage: "cancelled" });
  }

  // Reject or Accept: must be the named recipient and still an active member with evidence capability
  const viewAuthz = await requireIncidentCapability(user.id, item.incidentId, "incident:view");
  if ("error" in viewAuthz) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  if (pending.toUserId !== user.id) {
    return NextResponse.json(
      { error: "Only the named recipient may respond to this custody transfer." },
      { status: 403 }
    );
  }

  if (parsed.data.stage === "reject") {
    await db
      .update(custodyTransferRequests)
      .set({ status: "rejected", resolvedAt: now })
      .where(and(eq(custodyTransferRequests.id, pending.id), eq(custodyTransferRequests.status, "pending")));

    await appendAuditLog({
      incidentId: item.incidentId,
      actorId: user.id,
      action: "evidence.custody_transfer_rejected",
      targetType: "custody_transfer_request",
      targetId: pending.id,
      payload: { reason: parsed.data.reason ?? "Rejected by recipient" },
    });

    return NextResponse.json({ ok: true, stage: "rejected" });
  }

  // Stage: accept — require password OR passkey assertion in THIS request (recent login does not count)
  const ip = extractClientIp(req);
  const [ipRl, acctRl] = await Promise.all([
    checkIpRateLimitDb("reauth", ip, 15, 60_000),
    checkRateLimitDb(`reauth:acct:${user.id}`, 5, 60_000),
  ]);
  if (!ipRl.allowed || !acctRl.allowed) {
    return NextResponse.json(
      { error: "Too many re-authentication attempts. Please wait." },
      {
        status: 429,
        headers: { "Retry-After": String(Math.max(ipRl.retryAfterSec, acctRl.retryAfterSec)) },
      }
    );
  }

  const acceptData = parsed.data;
  if (acceptData.stage !== "accept") {
    return NextResponse.json({ error: "Invalid transfer stage" }, { status: 400 });
  }
  const recipientHasCap =
    roleHasCapability(viewAuthz.effectiveRole, "evidence:collect") ||
    roleHasCapability(viewAuthz.effectiveRole, "evidence:custody_transfer");
  if (!recipientHasCap) {
    return NextResponse.json(
      { error: "Your role does not permit accepting evidence custody." },
      { status: 403 }
    );
  }

  let reauthVerified = false;

  if (parsed.data.password) {
    const [dbUser] = await db
      .select({ passwordHash: users.passwordHash })
      .from(users)
      .where(eq(users.id, user.id))
      .limit(1);
    if (dbUser?.passwordHash) {
      reauthVerified = await verifyPassword(dbUser.passwordHash, parsed.data.password);
    }
  } else if (parsed.data.webauthn) {
    const [challengeRow] = await db
      .select()
      .from(authChallenges)
      .where(
        and(
          eq(authChallenges.id, parsed.data.webauthn.challengeId),
          eq(authChallenges.userId, user.id),
          gt(authChallenges.expiresAt, now)
        )
      )
      .limit(1);

    if (challengeRow) {
      await db.delete(authChallenges).where(eq(authChallenges.id, challengeRow.id));
      const credentialId = String(parsed.data.webauthn.response?.id ?? "");
      const [credRow] = await db
        .select()
        .from(webauthnCredentials)
        .where(
          and(
            eq(webauthnCredentials.id, credentialId),
            eq(webauthnCredentials.userId, user.id)
          )
        )
        .limit(1);

      if (credRow) {
        const verification = await verifyAuthenticationResponse({
          response: parsed.data.webauthn.response,
          expectedChallenge: challengeRow.challenge,
          expectedOrigin: process.env.WEBAUTHN_ORIGIN ?? "http://localhost:3000",
          expectedRPID: process.env.WEBAUTHN_RP_ID ?? "localhost",
          requireUserVerification: true,
          credential: {
            id: credRow.id,
            publicKey: Buffer.from(credRow.publicKey, "base64url"),
            counter: credRow.counter,
            transports: (credRow.transports ?? []) as AuthenticatorTransport[],
          },
        });
        reauthVerified = verification.verified;
      }
    }
  }

  if (!reauthVerified) {
    return NextResponse.json(
      {
        error: "Fresh password or passkey verification is required in this request.",
        reauthRequired: true,
      },
      { status: 401 }
    );
  }

  const txResult = await db.transaction(async (tx) => {
    const [updatedReq] = await tx
      .update(custodyTransferRequests)
      .set({ status: "accepted", resolvedAt: now })
      .where(
        and(
          eq(custodyTransferRequests.id, pending.id),
          eq(custodyTransferRequests.status, "pending")
        )
      )
      .returning();

    if (!updatedReq) {
      return { conflict: true as const };
    }

    const [updatedItem] = await tx
      .update(evidenceItems)
      .set({ currentCustodianId: user.id, version: item.version + 1 })
      .where(and(eq(evidenceItems.id, item.id), eq(evidenceItems.version, item.version)))
      .returning();

    if (!updatedItem) {
      throw new Error("VERSION_CONFLICT");
    }

    await tx.insert(custodyEvents).values({
      evidenceId: item.id,
      action: "transfer_accepted",
      actorId: user.id,
      recipientId: user.id,
      recipientReauthAt: now,
      purpose: acceptData.purpose.trim(),
      sha256AtEvent: item.sha256Server,
      occurredAt: now,
    });

    return { conflict: false as const, updatedItem };
  }).catch((e) => {
    if (e instanceof Error && e.message === "VERSION_CONFLICT") {
      return { conflict: true as const };
    }
    throw e;
  });

  if (txResult.conflict) {
    return NextResponse.json(
      { error: "Conflict: evidence item or transfer request was modified concurrently." },
      { status: 409 }
    );
  }

  await appendAuditLog({
    incidentId: item.incidentId,
    actorId: user.id,
    action: "evidence.custody_transfer_accepted",
    targetType: "evidence",
    targetId: item.id,
    payload: {
      requestId: pending.id,
      newCustodianId: user.id,
      purpose: acceptData.purpose.trim(),
    },
  });

  return NextResponse.json({
    ok: true,
    stage: "accepted",
    newCustodianId: user.id,
    recipientReauthAt: now.toISOString(),
  });
}
