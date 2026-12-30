import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  inboundWebhookEvents,
  incidentMemberships,
  incidents,
  users,
} from "@/db/schema";
import { eq } from "drizzle-orm";
import crypto from "node:crypto";
import { appendAuditLog } from "@/lib/audit";
import { timingSafeEqualHex } from "@/lib/crypto";
import { dispatchIncidentNotification } from "@/lib/notifications";

const inboundSchema = z.object({
  deliveryId: z.string().min(6).max(150),
  sourceSystem: z.string().min(2).max(100),
  title: z.string().min(3).max(200),
  summary: z.string().max(4000).default(""),
  incidentType: z.string().default("general"),
  severity: z
    .enum(["sev1_critical", "sev2_high", "sev3_medium", "sev4_low"])
    .default("sev2_high"),
});

export async function POST(req: Request) {
  const secret = process.env.INBOUND_WEBHOOK_SECRET;
  if (!secret) {
    return NextResponse.json(
      { error: "Inbound SIEM/EDR webhook is not configured (INBOUND_WEBHOOK_SECRET missing)." },
      { status: 503 }
    );
  }

  const timestampHeader = req.headers.get("x-ir-timestamp");
  const sigHeader = req.headers.get("x-ir-signature");
  if (!timestampHeader || !sigHeader) {
    return NextResponse.json({ error: "Missing authentication headers" }, { status: 401 });
  }

  const tsMs = Number(timestampHeader) * 1000;
  if (!Number.isFinite(tsMs) || Math.abs(Date.now() - tsMs) > 5 * 60_000) {
    return NextResponse.json(
      { error: "Replay protection: webhook timestamp outside 5-minute window" },
      { status: 401 }
    );
  }

  const rawBody = await req.text();
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`${timestampHeader}.${rawBody}`)
    .digest("hex");

  if (!timingSafeEqualHex(sigHeader, expectedSig)) {
    return NextResponse.json({ error: "Invalid webhook signature" }, { status: 401 });
  }

  const body = JSON.parse(rawBody);
  const parsed = inboundSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid inbound payload" }, { status: 400 });
  }

  const existingDelivery = await db
    .select({ id: inboundWebhookEvents.id })
    .from(inboundWebhookEvents)
    .where(eq(inboundWebhookEvents.deliveryId, parsed.data.deliveryId))
    .limit(1);

  if (existingDelivery.length > 0) {
    return NextResponse.json(
      { error: "Replay detected: deliveryId already processed" },
      { status: 409 }
    );
  }

  const [admin] = await db
    .select()
    .from(users)
    .where(eq(users.orgRole, "administrator"))
    .limit(1);

  if (!admin) {
    return NextResponse.json({ error: "No administrator account available" }, { status: 500 });
  }

  const now = new Date();
  const ref = `INC-${now.toISOString().slice(0, 10).replace(/-/g, "")}-${Math.random()
    .toString(36)
    .slice(2, 6)
    .toUpperCase()}`;

  const [created] = await db
    .insert(incidents)
    .values({
      referenceCode: ref,
      title: parsed.data.title,
      summary: `[${parsed.data.sourceSystem}] ${parsed.data.summary}`,
      incidentType: parsed.data.incidentType,
      severity: parsed.data.severity,
      declaredAt: now,
      createdBy: admin.id,
    })
    .returning();

  await db.insert(incidentMemberships).values({
    incidentId: created!.id,
    userId: admin.id,
    role: "incident_commander",
    grantedBy: admin.id,
  });

  await db.insert(inboundWebhookEvents).values({
    deliveryId: parsed.data.deliveryId,
    sourceSystem: parsed.data.sourceSystem,
    incidentId: created!.id,
  });

  await appendAuditLog({
    incidentId: created!.id,
    actorId: admin.id,
    action: "incident.opened_via_webhook",
    targetType: "incident",
    targetId: created!.id,
    payload: { sourceSystem: parsed.data.sourceSystem, deliveryId: parsed.data.deliveryId },
  });

  await dispatchIncidentNotification({
    incidentId: created!.id,
    eventType: "incident.opened_via_webhook",
    summary: created!.title,
    referenceCode: created!.referenceCode,
    severity: created!.severity,
  });

  return NextResponse.json({ incident: created }, { status: 201 });
}
