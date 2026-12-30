import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { chatMessages, users } from "@/db/schema";
import { asc, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const chatSchema = z.object({
  body: z.string().min(1).max(4000),
  isHandover: z.boolean().default(false),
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

  const messages = await db
    .select({
      id: chatMessages.id,
      body: chatMessages.body,
      mentionsJson: chatMessages.mentionsJson,
      isHandover: chatMessages.isHandover,
      authorName: users.displayName,
      createdAt: chatMessages.createdAt,
    })
    .from(chatMessages)
    .innerJoin(users, eq(chatMessages.authorId, users.id))
    .where(eq(chatMessages.incidentId, id))
    .orderBy(asc(chatMessages.createdAt));

  return NextResponse.json({ messages });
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
  const authz = await requireIncidentCapability(user.id, id, "incident:view");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }
  if (authz.effectiveRole === "executive") {
    return NextResponse.json({ error: "Executive role is read-only" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = chatSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Message cannot be empty" }, { status: 400 });
  }

  const mentions = Array.from(
    new Set(
      (parsed.data.body.match(/@([a-zA-Z0-9._-]+)/g) ?? []).map((m) => m.slice(1))
    )
  );

  const [created] = await db
    .insert(chatMessages)
    .values({
      incidentId: id,
      authorId: user.id,
      body: parsed.data.body.trim(),
      mentionsJson: mentions,
      isHandover: parsed.data.isHandover,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: parsed.data.isHandover ? "chat.handover_recorded" : "chat.message_posted",
    targetType: "chat_message",
    targetId: created!.id,
    payload: { mentions },
  });

  return NextResponse.json({ message: created }, { status: 201 });
}
