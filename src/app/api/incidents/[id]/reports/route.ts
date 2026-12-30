import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import {
  custodyEvents,
  decisions,
  evidenceItems,
  iocs,
  postIncidentReviews,
  reports,
  timelineEntries,
  users,
} from "@/db/schema";
import { and, desc, eq, inArray } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { requireIncidentCapability } from "@/lib/rbac";
import { generateA4IncidentPdf, ReportType } from "@/lib/pdf-report";
import { appendAuditLog } from "@/lib/audit";

const approveSchema = z.object({
  reportId: z.string().uuid(),
});

export async function GET(
  req: Request,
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

  const url = new URL(req.url);
  const reportTypeParam = url.searchParams.get("reportType") as ReportType | null;
  if (!reportTypeParam) {
    const list = await db
      .select()
      .from(reports)
      .where(eq(reports.incidentId, id))
      .orderBy(desc(reports.createdAt));
    return NextResponse.json({ reports: list });
  }

  const validTypes: ReportType[] = [
    "executive_summary",
    "full_technical",
    "chain_of_custody",
    "regulator_notification",
    "post_incident_review",
  ];
  if (!validTypes.includes(reportTypeParam)) {
    return NextResponse.json({ error: "Invalid reportType" }, { status: 400 });
  }

  const isRedacted = url.searchParams.get("redacted") === "true";
  const status = url.searchParams.get("status") === "approved" ? "approved" : "draft";

  const [tlRows, decRows, evRows, iocRows, pirRow] = await Promise.all([
    db
      .select({
        eventTime: timelineEntries.eventTime,
        source: timelineEntries.source,
        summary: timelineEntries.summary,
        actorName: users.displayName,
      })
      .from(timelineEntries)
      .leftJoin(users, eq(timelineEntries.actorId, users.id))
      .where(eq(timelineEntries.incidentId, id)),
    db
      .select({
        decidedAt: decisions.decidedAt,
        decision: decisions.decision,
        rationale: decisions.rationale,
        approvedByName: users.displayName,
      })
      .from(decisions)
      .innerJoin(users, eq(decisions.approvedBy, users.id))
      .where(eq(decisions.incidentId, id)),
    db.select().from(evidenceItems).where(eq(evidenceItems.incidentId, id)),
    db.select().from(iocs).where(eq(iocs.incidentId, id)),
    db
      .select()
      .from(postIncidentReviews)
      .where(eq(postIncidentReviews.incidentId, id))
      .limit(1),
  ]);

  const evIds = evRows.map((e) => e.id);
  const custodyRows =
    evIds.length > 0
      ? await db
          .select({
            occurredAt: custodyEvents.occurredAt,
            action: custodyEvents.action,
            actorName: users.displayName,
            purpose: custodyEvents.purpose,
            sha256AtEvent: custodyEvents.sha256AtEvent,
          })
          .from(custodyEvents)
          .innerJoin(users, eq(custodyEvents.actorId, users.id))
          .where(inArray(custodyEvents.evidenceId, evIds))
      : [];

  const prevReports = await db
    .select({ version: reports.version })
    .from(reports)
    .where(and(eq(reports.incidentId, id), eq(reports.reportType, reportTypeParam)))
    .orderBy(desc(reports.version))
    .limit(1);

  const nextVersion = (prevReports[0]?.version ?? 0) + 1;

  const pdf = await generateA4IncidentPdf({
    reportType: reportTypeParam,
    version: nextVersion,
    status,
    approvedByName: status === "approved" ? user.displayName : null,
    approvedAtIso: status === "approved" ? new Date().toISOString() : null,
    isRedacted,
    incident: {
      referenceCode: authz.incident.referenceCode,
      title: authz.incident.title,
      summary: authz.incident.summary,
      severity: authz.incident.severity,
      tlpLevel: authz.incident.tlpLevel,
      status: authz.incident.status,
      currentPhase: authz.incident.currentPhase,
      declaredAt: authz.incident.declaredAt.toISOString(),
      containedAt: authz.incident.containedAt?.toISOString() ?? null,
      recoveredAt: authz.incident.recoveredAt?.toISOString() ?? null,
    },
    timeline: tlRows.map((t) => ({
      eventTime: t.eventTime.toISOString(),
      source: t.source,
      summary: t.summary,
      actorName: t.actorName ?? "Responder",
    })),
    decisions: decRows.map((d) => ({
      decidedAt: d.decidedAt.toISOString(),
      decision: d.decision,
      rationale: d.rationale,
      approvedByName: d.approvedByName,
    })),
    evidence: evRows.map((e) => ({
      tagNumber: e.tagNumber,
      type: e.type,
      title: e.title,
      sha256Server: e.sha256Server,
      collectedAtServer: e.collectedAtServer.toISOString(),
      legalHold: e.legalHold,
    })),
    custody: custodyRows.map((c) => ({
      occurredAt: c.occurredAt.toISOString(),
      action: c.action,
      actorName: c.actorName,
      purpose: c.purpose,
      sha256AtEvent: c.sha256AtEvent,
    })),
    iocs: iocRows,
    pir: pirRow[0] ?? null,
  });

  const [savedReport] = await db
    .insert(reports)
    .values({
      incidentId: id,
      reportType: reportTypeParam,
      version: nextVersion,
      isRedacted,
      status,
      sha256: pdf.sha256,
      generatedBy: user.id,
      approvedBy: status === "approved" ? user.id : null,
      approvedAt: status === "approved" ? new Date() : null,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "report.generated",
    targetType: "report",
    targetId: savedReport!.id,
    payload: {
      reportType: reportTypeParam,
      version: nextVersion,
      isRedacted,
      status,
      sha256: pdf.sha256,
      pageCount: pdf.pageCount,
    },
  });

  const suffix = isRedacted ? "-redacted" : "";
  return new NextResponse(new Uint8Array(pdf.buffer), {
    status: 200,
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${authz.incident.referenceCode}-${reportTypeParam}-v${nextVersion}${suffix}.pdf"`,
      "X-Report-SHA256": pdf.sha256,
      "Cache-Control": "no-store",
    },
  });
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
  const authz = await requireIncidentCapability(user.id, id, "incident:edit");
  if ("error" in authz) {
    return NextResponse.json(
      { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: authz.error === "not_found" ? 404 : 403 }
    );
  }

  const body = await req.json().catch(() => null);
  const parsed = approveSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "reportId required" }, { status: 400 });
  }

  const [updated] = await db
    .update(reports)
    .set({
      status: "approved",
      approvedBy: user.id,
      approvedAt: new Date(),
    })
    .where(and(eq(reports.id, parsed.data.reportId), eq(reports.incidentId, id)))
    .returning();

  if (!updated) {
    return NextResponse.json({ error: "Report not found" }, { status: 404 });
  }

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "report.approved",
    targetType: "report",
    targetId: updated.id,
    payload: { sha256: updated.sha256 },
  });

  return NextResponse.json({ report: updated });
}
