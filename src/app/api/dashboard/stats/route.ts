import { NextResponse } from "next/server";
import { db } from "@/db";
import {
  evidenceItems,
  incidentMemberships,
  incidents,
  regulatoryClocks,
  tasks,
} from "@/db/schema";
import { and, eq, gt, inArray, isNull, or } from "drizzle-orm";
import { getCurrentUser } from "@/lib/auth";

function avgMinutes(pairs: Array<[Date | null, Date | null]>): number | null {
  const diffs: number[] = [];
  for (const [start, end] of pairs) {
    if (start && end) {
      const ms = end.getTime() - start.getTime();
      if (ms >= 0) diffs.push(ms / 60_000);
    }
  }
  if (diffs.length === 0) return null;
  return Math.round(diffs.reduce((a, b) => a + b, 0) / diffs.length);
}

export async function GET() {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorised" }, { status: 401 });
  }

  const now = new Date();
  const assignedRows = await db
    .select({ incident: incidents })
    .from(incidents)
    .innerJoin(
      incidentMemberships,
      and(
        eq(incidentMemberships.incidentId, incidents.id),
        eq(incidentMemberships.userId, user.id),
        or(isNull(incidentMemberships.expiresAt), gt(incidentMemberships.expiresAt, now))
      )
    );

  // Exclude exercise mode incidents from live operational statistics
  const liveIncidents = assignedRows
    .map((r) => r.incident)
    .filter((i) => !i.isExercise && i.status !== "false_positive" && i.status !== "duplicate");

  const openIncidents = liveIncidents.filter((i) => i.status !== "closed");
  const bySeverity: Record<string, number> = {};
  const byPhase: Record<string, number> = {};
  const byType: Record<string, number> = {};

  for (const inc of openIncidents) {
    bySeverity[inc.severity] = (bySeverity[inc.severity] ?? 0) + 1;
    byPhase[inc.currentPhase] = (byPhase[inc.currentPhase] ?? 0) + 1;
  }
  for (const inc of liveIncidents) {
    byType[inc.incidentType] = (byType[inc.incidentType] ?? 0) + 1;
  }

  const incidentIds = liveIncidents.map((i) => i.id);
  const evidenceCount =
    incidentIds.length > 0
      ? (
          await db
            .select({ id: evidenceItems.id })
            .from(evidenceItems)
            .where(inArray(evidenceItems.incidentId, incidentIds))
        ).length
      : 0;

  const openTasks =
    incidentIds.length > 0
      ? await db
          .select({ id: tasks.id, dueAt: tasks.dueAt, status: tasks.status })
          .from(tasks)
          .where(inArray(tasks.incidentId, incidentIds))
      : [];

  const overdueTasks = openTasks.filter(
    (t) => t.status !== "done" && t.dueAt && t.dueAt.getTime() < now.getTime()
  ).length;

  const activeClocks =
    incidentIds.length > 0
      ? await db
          .select()
          .from(regulatoryClocks)
          .where(
            and(
              inArray(regulatoryClocks.incidentId, incidentIds),
              isNull(regulatoryClocks.submittedAt)
            )
          )
      : [];

  return NextResponse.json({
    serverTimeUtc: now.toISOString(),
    openCount: openIncidents.length,
    totalLiveCount: liveIncidents.length,
    bySeverity,
    byPhase,
    repeatTypes: byType,
    mttdMinutes: avgMinutes(liveIncidents.map((i) => [i.occurredAt, i.detectedAt])),
    mttaMinutes: avgMinutes(liveIncidents.map((i) => [i.detectedAt, i.declaredAt])),
    mttcMinutes: avgMinutes(liveIncidents.map((i) => [i.declaredAt, i.containedAt])),
    mttrMinutes: avgMinutes(liveIncidents.map((i) => [i.declaredAt, i.recoveredAt])),
    evidenceCount,
    overdueTasks,
    approachingDeadlines: activeClocks,
  });
}
