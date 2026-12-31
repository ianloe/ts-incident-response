import { db } from "@/db";
import { incidentMemberships, incidents } from "@/db/schema";
import { and, eq, gt, isNull, or } from "drizzle-orm";

export type OrgRole =
  | "administrator"
  | "incident_commander"
  | "responder"
  | "evidence_custodian"
  | "scribe"
  | "legal_privacy"
  | "communications"
  | "executive"
  | "external_party";

export type IncidentCapability =
  | "incident:view"
  | "incident:edit"
  | "incident:assign_team"
  | "incident:correct_timestamps"
  | "evidence:collect"
  | "evidence:custody_transfer"
  | "evidence:legal_hold"
  | "audit:verify"
  | "ai:use"
  | "report:generate"
  | "report:approve";

const ROLE_CAPABILITIES: Record<OrgRole, ReadonlySet<IncidentCapability>> = {
  administrator: new Set([
    "incident:view",
    "incident:edit",
    "incident:assign_team",
    "incident:correct_timestamps",
    "audit:verify",
  ]),
  incident_commander: new Set([
    "incident:view",
    "incident:edit",
    "incident:assign_team",
    "incident:correct_timestamps",
    "evidence:collect",
    "audit:verify",
    "ai:use",
    "report:generate",
    "report:approve",
  ]),
  responder: new Set([
    "incident:view",
    "incident:edit",
    "evidence:collect",
    "ai:use",
  ]),
  evidence_custodian: new Set([
    "incident:view",
    "evidence:collect",
    "evidence:custody_transfer",
    "evidence:legal_hold",
    "audit:verify",
    "ai:use",
    "report:generate",
  ]),
  scribe: new Set([
    "incident:view",
    "incident:edit",
    "ai:use",
    "report:generate",
  ]),
  legal_privacy: new Set([
    "incident:view",
    "evidence:legal_hold",
    "audit:verify",
    "ai:use",
    "report:generate",
    "report:approve",
  ]),
  communications: new Set([
    "incident:view",
    "ai:use",
  ]),
  executive: new Set(["incident:view"]),
  external_party: new Set(["incident:view"]),
};

export function roleHasCapability(role: OrgRole, cap: IncidentCapability): boolean {
  return ROLE_CAPABILITIES[role]?.has(cap) ?? false;
}

export interface IncidentAccessContext {
  incident: typeof incidents.$inferSelect;
  effectiveRole: OrgRole;
}

/**
 * Resolves a user's access to a specific incident.
 * Restricted incidents are invisible (returns null -> 404) to everyone not named
 * in incident_memberships, including administrators.
 */
export async function getIncidentAccess(
  userId: string,
  incidentId: string
): Promise<IncidentAccessContext | null> {
  const now = new Date();

  const [row] = await db
    .select({
      incident: incidents,
      membershipRole: incidentMemberships.role,
    })
    .from(incidents)
    .innerJoin(
      incidentMemberships,
      and(
        eq(incidentMemberships.incidentId, incidents.id),
        eq(incidentMemberships.userId, userId),
        or(isNull(incidentMemberships.expiresAt), gt(incidentMemberships.expiresAt, now))
      )
    )
    .where(eq(incidents.id, incidentId))
    .limit(1);

  if (!row) {
    return null;
  }

  return {
    incident: row.incident,
    effectiveRole: row.membershipRole,
  };
}

export async function requireIncidentCapability(
  userId: string,
  incidentId: string,
  capability: IncidentCapability
): Promise<IncidentAccessContext | { error: "not_found" | "forbidden" }> {
  const access = await getIncidentAccess(userId, incidentId);
  if (!access) {
    return { error: "not_found" };
  }
  if (!roleHasCapability(access.effectiveRole, capability)) {
    return { error: "forbidden" };
  }
  return access;
}
