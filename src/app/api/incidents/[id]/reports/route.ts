import { NextResponse } from "next/server";
import { z } from "zod";
import crypto from "node:crypto";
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
import { requireIncidentCapability, roleHasCapability } from "@/lib/rbac";
import { generateA4IncidentPdf, ReportDataPayload, ReportType } from "@/lib/pdf-report";
import { appendAuditLog } from "@/lib/audit";
import { getEvidenceObjectBytes, putLockedEvidenceObject } from "@/lib/s3";

const postReportSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("generate"),
    reportType: z.enum([
      "executive_summary",
      "full_technical",
      "chain_of_custody",
      "regulator_notification",
      "post_incident_review",
    ]),
    isRedacted: z.boolean().default(false),
  }),
  z.object({
    action: z.literal("approve"),
    reportId: z.string().uuid(),
  }),
]);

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

  const canSeeDrafts =
    roleHasCapability(authz.effectiveRole, "report:generate") ||
    roleHasCapability(authz.effectiveRole, "report:approve");

  const canAccessReport = (r: { status: string; isRedacted: boolean }) => {
    if (r.status !== "approved" && !canSeeDrafts) {
      return false;
    }
    if (authz.effectiveRole === "external_party") {
      return r.status === "approved" && r.isRedacted;
    }
    if (authz.effectiveRole === "executive") {
      return r.status === "approved";
    }
    return true;
  };

  const url = new URL(req.url);
  const reportId = url.searchParams.get("reportId");
  if (reportId) {
    const [row] = await db
      .select()
      .from(reports)
      .where(and(eq(reports.id, reportId), eq(reports.incidentId, id)))
      .limit(1);

    if (!row || !row.objectKey) {
      return NextResponse.json({ error: "Report not found" }, { status: 404 });
    }

    if (!canAccessReport(row)) {
      return NextResponse.json({ error: "Forbidden" }, { status: 403 });
    }

    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    const bytes = await getEvidenceObjectBytes(bucket, row.objectKey);
    const suffix = row.isRedacted ? "-redacted" : "";

    await appendAuditLog({
      incidentId: id,
      actorId: user.id,
      action: "report.downloaded",
      targetType: "report",
      targetId: row.id,
      payload: {
        reportType: row.reportType,
        version: row.version,
        status: row.status,
        isRedacted: row.isRedacted,
      },
    });

    return new NextResponse(new Uint8Array(bytes), {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": `attachment; filename="${authz.incident.referenceCode}-${row.reportType}-v${row.version}${suffix}.pdf"`,
        "X-Report-SHA256": row.sha256,
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
    });
  }

  // GET never creates or modifies reports; status=approved query parameter is ignored
  const rawList = await db
    .select({
      id: reports.id,
      reportType: reports.reportType,
      version: reports.version,
      isRedacted: reports.isRedacted,
      status: reports.status,
      sha256: reports.sha256,
      objectKey: reports.objectKey,
      draftReportId: reports.draftReportId,
      generatedBy: reports.generatedBy,
      approvedBy: reports.approvedBy,
      approvedAt: reports.approvedAt,
      createdAt: reports.createdAt,
    })
    .from(reports)
    .where(eq(reports.incidentId, id))
    .orderBy(desc(reports.createdAt));

  return NextResponse.json(
    { reports: rawList.filter(canAccessReport) },
    { headers: { "Cache-Control": "no-store" } }
  );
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
  const body = await req.json().catch(() => null);
  const parsed = postReportSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid report action payload" }, { status: 400 });
  }

  const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
  const retainUntil = new Date(Date.now() + 2555 * 86_400_000);

  if (parsed.data.action === "generate") {
    const authz = await requireIncidentCapability(user.id, id, "report:generate");
    if ("error" in authz) {
      return NextResponse.json(
        { error: authz.error === "not_found" ? "Not found" : "Forbidden" },
        { status: authz.error === "not_found" ? 404 : 403 }
      );
    }

    const reportType = parsed.data.reportType as ReportType;
    const isRedacted = parsed.data.isRedacted;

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
      .where(and(eq(reports.incidentId, id), eq(reports.reportType, reportType)))
      .orderBy(desc(reports.version))
      .limit(1);

    const nextVersion = (prevReports[0]?.version ?? 0) + 1;

    const snapshot: ReportDataPayload = {
      reportType,
      version: nextVersion,
      status: "draft",
      approvedByName: null,
      approvedAtIso: null,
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
    };

    const pdf = await generateA4IncidentPdf(snapshot);
    const objectKey = `incidents/${id}/reports/${crypto.randomUUID()}.pdf`;
    const locked = await putLockedEvidenceObject({
      bucket,
      key: objectKey,
      body: pdf.buffer,
      contentType: "application/pdf",
      retainUntil,
      legalHold: false,
    });

    const [savedReport] = await db
      .insert(reports)
      .values({
        incidentId: id,
        reportType,
        version: nextVersion,
        isRedacted,
        status: "draft",
        sha256: pdf.sha256,
        objectKey,
        objectVersionId: locked.versionId,
        snapshotJson: snapshot as unknown as Record<string, unknown>,
        generatedBy: user.id,
      })
      .returning();

    await appendAuditLog({
      incidentId: id,
      actorId: user.id,
      action: "report.generated",
      targetType: "report",
      targetId: savedReport!.id,
      payload: {
        reportType,
        version: nextVersion,
        isRedacted,
        status: "draft",
        sha256: pdf.sha256,
        objectKey,
      },
    });

    return NextResponse.json({ report: savedReport }, { status: 201 });
  }

  // Action: approve — requires report:approve and cannot be the same user who generated the draft
  const approveAuthz = await requireIncidentCapability(user.id, id, "report:approve");
  if ("error" in approveAuthz) {
    return NextResponse.json(
      { error: approveAuthz.error === "not_found" ? "Not found" : "Forbidden" },
      { status: approveAuthz.error === "not_found" ? 404 : 403 }
    );
  }

  const [draft] = await db
    .select()
    .from(reports)
    .where(and(eq(reports.id, parsed.data.reportId), eq(reports.incidentId, id)))
    .limit(1);

  if (!draft) {
    return NextResponse.json({ error: "Report not found" }, { status: 404 });
  }
  if (draft.status !== "draft") {
    return NextResponse.json(
      { error: "Only draft reports can be approved." },
      { status: 409 }
    );
  }
  if (draft.generatedBy === user.id) {
    return NextResponse.json(
      { error: "Separation of duties: the report generator cannot approve their own report." },
      { status: 403 }
    );
  }
  if (!draft.snapshotJson) {
    return NextResponse.json(
      { error: "Draft snapshot unavailable for deterministic approval." },
      { status: 409 }
    );
  }

  const prevReports = await db
    .select({ version: reports.version })
    .from(reports)
    .where(and(eq(reports.incidentId, id), eq(reports.reportType, draft.reportType)))
    .orderBy(desc(reports.version))
    .limit(1);

  const nextVersion = (prevReports[0]?.version ?? draft.version) + 1;
  const now = new Date();
  const approvedSnapshot: ReportDataPayload = {
    ...(draft.snapshotJson as unknown as ReportDataPayload),
    version: nextVersion,
    status: "approved",
    approvedByName: user.displayName,
    approvedAtIso: now.toISOString(),
  };

  // Produce the approved PDF from the exact reviewed draft snapshot (never re-querying live data)
  const pdf = await generateA4IncidentPdf(approvedSnapshot);
  const objectKey = `incidents/${id}/reports/${crypto.randomUUID()}.pdf`;
  const locked = await putLockedEvidenceObject({
    bucket,
    key: objectKey,
    body: pdf.buffer,
    contentType: "application/pdf",
    retainUntil,
    legalHold: false,
  });

  const [approvedReport] = await db
    .insert(reports)
    .values({
      incidentId: id,
      reportType: draft.reportType,
      version: nextVersion,
      isRedacted: draft.isRedacted,
      status: "approved",
      sha256: pdf.sha256,
      objectKey,
      objectVersionId: locked.versionId,
      draftReportId: draft.id,
      snapshotJson: approvedSnapshot as unknown as Record<string, unknown>,
      generatedBy: draft.generatedBy,
      approvedBy: user.id,
      approvedAt: now,
    })
    .returning();

  await appendAuditLog({
    incidentId: id,
    actorId: user.id,
    action: "report.approved",
    targetType: "report",
    targetId: approvedReport!.id,
    payload: {
      draftReportId: draft.id,
      version: nextVersion,
      sha256: pdf.sha256,
      objectKey,
    },
  });

  return NextResponse.json({ report: approvedReport }, { status: 201 });
}
