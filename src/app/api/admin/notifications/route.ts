import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { notificationChannels } from "@/db/schema";
import { asc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { encryptSecret } from "@/lib/crypto";
import { validateOutboundUrl } from "@/lib/ssrf";
import { appendAuditLog } from "@/lib/audit";

const createChannelSchema = z.object({
  name: z.string().trim().min(2).max(100),
  kind: z.enum(["slack", "teams", "email_relay", "webhook"]),
  endpointUrl: z.string().url(),
  secret: z.string().max(500).optional(),
  allowPrivateNetwork: z.boolean().default(false),
  isEnabled: z.boolean().default(true),
});

const patchChannelSchema = z.object({
  id: z.string().uuid(),
  isEnabled: z.boolean().optional(),
  endpointUrl: z.string().url().optional(),
  allowPrivateNetwork: z.boolean().optional(),
  secret: z.string().max(500).optional(),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const rows = await db
    .select()
    .from(notificationChannels)
    .orderBy(asc(notificationChannels.name));

  return NextResponse.json({
    channels: rows.map((c) => ({
      id: c.id,
      name: c.name,
      kind: c.kind,
      endpointUrl: c.endpointUrl,
      hasSecret: Boolean(c.encryptedSecret),
      allowPrivateNetwork: c.allowPrivateNetwork,
      isEnabled: c.isEnabled,
      createdAt: c.createdAt,
    })),
  });
}

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = createChannelSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid notification channel payload" }, { status: 400 });
  }

  const ssrf = await validateOutboundUrl(
    parsed.data.endpointUrl,
    parsed.data.allowPrivateNetwork
  );
  if (!ssrf.ok) {
    return NextResponse.json(
      { error: `SSRF protection blocked endpointUrl: ${ssrf.reason}` },
      { status: 400 }
    );
  }

  const encryptedSecret =
    parsed.data.secret && parsed.data.secret.trim().length > 0
      ? encryptSecret(parsed.data.secret.trim())
      : null;

  const [created] = await db
    .insert(notificationChannels)
    .values({
      name: parsed.data.name,
      kind: parsed.data.kind,
      endpointUrl: parsed.data.endpointUrl.trim(),
      encryptedSecret,
      allowPrivateNetwork: parsed.data.allowPrivateNetwork,
      isEnabled: parsed.data.isEnabled,
    })
    .returning();

  await appendAuditLog({
    actorId: user.id,
    action: "admin.notification_channel_created",
    targetType: "notification_channel",
    targetId: created!.id,
    payload: { name: created!.name, kind: created!.kind },
  });

  return NextResponse.json(
    {
      channel: {
        id: created!.id,
        name: created!.name,
        kind: created!.kind,
        endpointUrl: created!.endpointUrl,
        hasSecret: Boolean(created!.encryptedSecret),
        allowPrivateNetwork: created!.allowPrivateNetwork,
        isEnabled: created!.isEnabled,
        createdAt: created!.createdAt,
      },
    },
    { status: 201 }
  );
}

export async function PATCH(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = patchChannelSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid update payload" }, { status: 400 });
  }

  const [existing] = await db
    .select()
    .from(notificationChannels)
    .where(eq(notificationChannels.id, parsed.data.id))
    .limit(1);

  if (!existing) {
    return NextResponse.json({ error: "Channel not found" }, { status: 404 });
  }

  const nextUrl = parsed.data.endpointUrl?.trim() ?? existing.endpointUrl;
  const nextAllowPriv = parsed.data.allowPrivateNetwork ?? existing.allowPrivateNetwork;
  if (parsed.data.endpointUrl !== undefined || parsed.data.allowPrivateNetwork !== undefined) {
    const ssrf = await validateOutboundUrl(nextUrl, nextAllowPriv);
    if (!ssrf.ok) {
      return NextResponse.json(
        { error: `SSRF protection blocked endpointUrl: ${ssrf.reason}` },
        { status: 400 }
      );
    }
  }

  const [updated] = await db
    .update(notificationChannels)
    .set({
      endpointUrl: nextUrl,
      allowPrivateNetwork: nextAllowPriv,
      ...(parsed.data.isEnabled !== undefined ? { isEnabled: parsed.data.isEnabled } : {}),
      ...(parsed.data.secret && parsed.data.secret.trim().length > 0
        ? { encryptedSecret: encryptSecret(parsed.data.secret.trim()) }
        : {}),
    })
    .where(eq(notificationChannels.id, existing.id))
    .returning();

  await appendAuditLog({
    actorId: user.id,
    action: "admin.notification_channel_updated",
    targetType: "notification_channel",
    targetId: existing.id,
    payload: { isEnabled: updated!.isEnabled },
  });

  return NextResponse.json({
    channel: {
      id: updated!.id,
      name: updated!.name,
      kind: updated!.kind,
      endpointUrl: updated!.endpointUrl,
      hasSecret: Boolean(updated!.encryptedSecret),
      allowPrivateNetwork: updated!.allowPrivateNetwork,
      isEnabled: updated!.isEnabled,
      createdAt: updated!.createdAt,
    },
  });
}

export async function DELETE(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const id = new URL(req.url).searchParams.get("id");
  if (!id) {
    return NextResponse.json({ error: "id query parameter required" }, { status: 400 });
  }

  await db.delete(notificationChannels).where(eq(notificationChannels.id, id));
  await appendAuditLog({
    actorId: user.id,
    action: "admin.notification_channel_deleted",
    targetType: "notification_channel",
    targetId: id,
  });

  return NextResponse.json({ ok: true });
}
