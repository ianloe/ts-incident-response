import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  incidentMemberships,
  incidents,
  incidentTimestampCorrections,
  users,
} from "@/db/schema";
import { and, eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { getIncidentAccess, requireIncidentCapability } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const patchIncidentSchema = z.object({
  version: z.number().int().positive(),
  title: z.string().min(3).max(200).optional(),
  summary: z.string().max(4000).optional(),
  severity: z.enum(["sev1_critical", "sev2_high", "sev3_medium", "sev4_low"]).optional(),
  tlpLevel: z
    .enum(["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"])
    .optional(),
  status: z
    .enum([
      "triage",
      "active",
      "contained",
      "eradicated",
      "recovered",
      "closed",
      "false_positive",
      "duplicate",
    ])
    .optional(),
  aiEnabled: z.boolean().optional(),
  timestampCorrection: z
    .object({
      fieldName: z.enum([
        "occurredAt",
        "detectedAt",
        "reportedAt",
        "declaredAt",
        "containedAt",
        "eradicatedAt",
        "recoveredAt",
        "closedAt",
      ]),
      newValue: z.string().datetime(),
      reason: z.string().min(5).max(500),
    })
    .optional(),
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
  const access = await getIncidentAccess(user.id, id);
  if (!access) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const members = await db
    .select({
      id: incidentMemberships.id,
      userId: users.id,
      displayName: users.displayName,
      email: users.email,
      role: incidentMemberships.role,
      expiresAt: incidentMemberships.expiresAt,
    })
    .from(incidentMemberships)
    .innerJoin(users, eq(incidentMemberships.userId, users.id))
    .where(eq(incidentMemberships.incidentId, id));

  return NextResponse.json({
    serverTimeUtc: new Date().toISOString(),
    incident: access.incident,
    myRole: access.effectiveRole,
    members,
  });
}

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
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = patchIncidentSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid update payload", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const data = parsed.data;

  if (data.timestampCorrection) {
    const tsAuthz = await requireIncidentCapability(
      user.id,
      id,
      "incident:correct_timestamps"
    );
    if ("error" in tsAuthz) {
      return NextResponse.json(
        { error: "Only incident commanders or administrators may correct lifecycle timestamps" },
        { status: 403 }
      );
    }
  }

  if (data.aiEnabled !== undefined && data.aiEnabled !== authz.incident.aiEnabled) {
    if (authz.effectiveRole !== "incident_commander") {
      return NextResponse.json(
        { error: "Only an incident commander may enable or disable AI on an incident." },
        { status: 403 }
      );
    }
  }

  const updates: Partial<typeof incidents.$inferInsert> = {
    updatedAt: new Date(),
    version: data.version + 1,
  };
  if (data.title !== undefined) updates.title = data.title.trim();
  if (data.summary !== undefined) updates.summary = data.summary.trim();
  if (data.severity !== undefined) updates.severity = data.severity;
  if (data.tlpLevel !== undefined) updates.tlpLevel = data.tlpLevel;
  if (data.status !== undefined) updates.status = data.status;
  if (data.aiEnabled !== undefined) updates.aiEnabled = data.aiEnabled;

  if (data.timestampCorrection) {
    const field = data.timestampCorrection.fieldName;
    const oldVal = authz.incident[field];
    const newVal = new Date(data.timestampCorrection.newValue);
    updates[field] = newVal;

    await db.insert(incidentTimestampCorrections).values({
      incidentId: id,
      fieldName: field,
      oldValue: oldVal,
      newValue: newVal,
      reason: data.timestampCorrection.reason.trim(),
      actorId: user.id,
    });
  }

  const [updated] = await db
    .update(incidents)
    .set(updates)
    .where(and(eq(incidents.id, id), eq(incidents.version, data.version)))
    .returning();

  if (!updated) {
    return NextResponse.json(
      {
        error: "Conflict: this incident was modified by another responder. Reload and review changes.",
      },
      { status: 409 }
    );
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: data.timestampCorrection ? "incident.timestamp_corrected" : "incident.updated",
    targetType: "incident",
    targetId: id,
    payload: {
      version: updated.version,
      fields: Object.keys(data).filter((k) => k !== "version"),
      ...(data.aiEnabled !== undefined && data.aiEnabled !== authz.incident.aiEnabled
        ? { aiEnabled: { from: authz.incident.aiEnabled, to: data.aiEnabled } }
        : {}),
    },
  });

  return NextResponse.json({ incident: updated });
}
