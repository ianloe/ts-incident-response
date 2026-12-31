import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { frameworks, incidentMemberships, incidents } from "@/db/schema";
import { and, desc, eq, gt, isNull, or } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { isTlpBlockedForRole } from "@/lib/rbac";
import { appendAuditLog } from "@/lib/audit";

const createIncidentSchema = z.object({
  title: z.string().min(3).max(200),
  summary: z.string().max(4000).default(""),
  incidentType: z.string().min(2).max(60).default("general"),
  severity: z
    .enum(["sev1_critical", "sev2_high", "sev3_medium", "sev4_low"])
    .default("sev2_high"),
  tlpLevel: z
    .enum(["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"])
    .default("TLP:AMBER"),
  isRestricted: z.boolean().default(false),
  isExercise: z.boolean().default(false),
  aiEnabled: z.boolean().optional(),
  frameworkCode: z.string().optional(),
  occurredAt: z.string().datetime().optional(),
  detectedAt: z.string().datetime().optional(),
  reportedAt: z.string().datetime().optional(),
  clientMutationId: z.string().max(100).optional(),
  clientCreatedAt: z.string().datetime().optional(),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const now = new Date();
  const rows = await db
    .select({
      incident: incidents,
      role: incidentMemberships.role,
    })
    .from(incidents)
    .innerJoin(
      incidentMemberships,
      and(
        eq(incidentMemberships.incidentId, incidents.id),
        eq(incidentMemberships.userId, user.id),
        or(isNull(incidentMemberships.expiresAt), gt(incidentMemberships.expiresAt, now))
      )
    )
    .orderBy(desc(incidents.declaredAt));

  return NextResponse.json({
    serverTimeUtc: now.toISOString(),
    incidents: rows
      .filter((r) => !isTlpBlockedForRole(r.role, r.incident.tlpLevel))
      .map((r) => ({ ...r.incident, myRole: r.role })),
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

  if (user.orgRole !== "administrator" && user.orgRole !== "incident_commander") {
    return NextResponse.json(
      { error: "Only administrators or incident commanders may declare incidents" },
      { status: 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = createIncidentSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid incident payload", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const data = parsed.data;
  const serverNow = new Date();
  const clientCreatedAt = data.clientCreatedAt ? new Date(data.clientCreatedAt) : null;
  const clockDriftMs = clientCreatedAt ? serverNow.getTime() - clientCreatedAt.getTime() : null;

  // Resolve framework (requested or org default)
  const [framework] = data.frameworkCode
    ? await db
        .select()
        .from(frameworks)
        .where(eq(frameworks.code, data.frameworkCode))
        .limit(1)
    : await db
        .select()
        .from(frameworks)
        .where(eq(frameworks.isDefault, true))
        .limit(1);

  const firstPhase = framework?.phasesJson?.[0]?.key ?? "preparation";
  const prefix = data.isExercise ? "EX" : "INC";
  const datePart = serverNow.toISOString().slice(0, 10).replace(/-/g, "");
  const suffix = Math.random().toString(36).slice(2, 6).toUpperCase();
  const referenceCode = `${prefix}-${datePart}-${suffix}`;

  // Restricted incidents default AI off unless explicitly enabled
  const aiEnabled = data.aiEnabled ?? !data.isRestricted;

  const created = await db.transaction(async (tx) => {
    const [inc] = await tx
      .insert(incidents)
      .values({
        referenceCode,
        title: data.title.trim(),
        summary: data.summary.trim(),
        incidentType: data.incidentType,
        severity: data.severity,
        tlpLevel: data.tlpLevel,
        status: "triage",
        isRestricted: data.isRestricted,
        isExercise: data.isExercise,
        aiEnabled,
        frameworkId: framework?.id ?? null,
        currentPhase: firstPhase,
        occurredAt: data.occurredAt ? new Date(data.occurredAt) : null,
        detectedAt: data.detectedAt ? new Date(data.detectedAt) : null,
        reportedAt: data.reportedAt ? new Date(data.reportedAt) : null,
        declaredAt: serverNow,
        clientMutationId: data.clientMutationId ?? null,
        clientCreatedAt,
        serverReceivedAt: serverNow,
        clockDriftMs,
        createdBy: user.id,
      })
      .returning();

    await tx.insert(incidentMemberships).values({
      incidentId: inc!.id,
      userId: user.id,
      role: "incident_commander",
      grantedBy: user.id,
    });

    return inc!;
  });

  await appendAuditLog({
    incidentId: created.id,
    actorId: user.id,
    action: "incident.declared",
    targetType: "incident",
    targetId: created.id,
    payload: {
      referenceCode: created.referenceCode,
      severity: created.severity,
      tlpLevel: created.tlpLevel,
      isRestricted: created.isRestricted,
      isExercise: created.isExercise,
    },
  });

  return NextResponse.json({ incident: created }, { status: 201 });
}
