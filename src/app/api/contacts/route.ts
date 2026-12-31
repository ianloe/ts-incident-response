import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { contacts } from "@/db/schema";
import { desc } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { roleHasCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const contactSchema = z.object({
  name: z.string().min(2).max(150),
  roleTitle: z.string().min(2).max(150),
  organisation: z.string().max(150).default("Internal"),
  email: z.string().email(),
  phone: z.string().max(60).default(""),
  onCallWindow: z.string().max(100).default(""),
  isPrimaryOnCall: z.boolean().default(false),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (!roleHasCapability(user.orgRole, "contacts:view")) {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const rows = await db
    .select()
    .from(contacts)
    .orderBy(desc(contacts.isPrimaryOnCall));

  return NextResponse.json({ contacts: rows });
}

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }
  if (user.orgRole !== "administrator" && user.orgRole !== "incident_commander") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = contactSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid contact payload" }, { status: 400 });
  }

  const [created] = await db
    .insert(contacts)
    .values({
      name: parsed.data.name.trim(),
      roleTitle: parsed.data.roleTitle.trim(),
      organisation: parsed.data.organisation.trim(),
      email: parsed.data.email.trim(),
      phone: parsed.data.phone.trim(),
      onCallWindow: parsed.data.onCallWindow.trim(),
      isPrimaryOnCall: parsed.data.isPrimaryOnCall,
    })
    .returning();

  await appendAuditLog({
    actorId: user.id,
    action: "contacts.added",
    targetType: "contact",
    targetId: created!.id,
    payload: { name: created!.name },
  });

  return NextResponse.json({ contact: created }, { status: 201 });
}
