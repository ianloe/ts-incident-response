import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import {
  evidenceItems,
  incidentMemberships,
  incidents,
  iocs,
  users,
} from "@/db/schema";
import { eq, inArray } from "drizzle-orm";
import { actAsUser, clearActingUser } from "./test-helpers";
import type { OrgRole } from "@/lib/rbac";

import * as downloadRoute from "@/app/api/evidence/[evidenceId]/download/route";
import { GET as exportBundleGet } from "@/app/api/incidents/[id]/export-bundle/route";
import { POST as chatPost } from "@/app/api/incidents/[id]/chat/route";
import { GET as contactsGet } from "@/app/api/contacts/route";
import { POST as reportsPost } from "@/app/api/incidents/[id]/reports/route";
import { GET as incidentGet, PATCH as incidentPatch } from "@/app/api/incidents/[id]/route";
import { GET as evidenceGet } from "@/app/api/incidents/[id]/evidence/route";
import { GET as iocsGet } from "@/app/api/incidents/[id]/iocs/route";
import { POST as aiPost } from "@/app/api/incidents/[id]/ai/route";

const ALL_ROLES: OrgRole[] = [
  "administrator",
  "incident_commander",
  "responder",
  "evidence_custodian",
  "scribe",
  "legal_privacy",
  "communications",
  "executive",
  "external_party",
];

describe("Item 7: Role permissions, TLP enforcement, and AI controls", () => {
  const roleUserIds = {} as Record<OrgRole, string>;
  let incidentId = "";
  let restrictedIncidentId = "";
  let tlpRedIncidentId = "";
  let evidenceId = "";
  let redEvidenceId = "";
  let redIocId = "";
  const createdUserIds: string[] = [];
  const createdIncidentIds: string[] = [];

  beforeAll(async () => {
    const suffix = Date.now();
    for (const role of ALL_ROLES) {
      const [u] = await db
        .insert(users)
        .values({
          email: `item7-${role}-${suffix}@example.com`,
          displayName: `Item7 ${role}`,
          passwordHash: "hash",
          orgRole: role,
          totpEnabled: true,
        })
        .returning();
      roleUserIds[role] = u!.id;
      createdUserIds.push(u!.id);
    }

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM7-${suffix}`,
        title: "Item 7 RBAC Test Incident",
        summary: "Testing RBAC and AI controls",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        aiEnabled: false,
        isRestricted: false,
        createdBy: roleUserIds.incident_commander,
      })
      .returning();
    incidentId = inc!.id;
    createdIncidentIds.push(incidentId);

    const [restInc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM7-REST-${suffix}`,
        title: "Item 7 Restricted Incident",
        summary: "Restricted",
        severity: "sev1_critical",
        tlpLevel: "TLP:AMBER+STRICT",
        status: "active",
        aiEnabled: true,
        isRestricted: true,
        createdBy: roleUserIds.incident_commander,
      })
      .returning();
    restrictedIncidentId = restInc!.id;
    createdIncidentIds.push(restrictedIncidentId);

    const [redInc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM7-RED-${suffix}`,
        title: "Item 7 TLP RED Incident",
        summary: "TLP RED",
        severity: "sev1_critical",
        tlpLevel: "TLP:RED",
        status: "active",
        aiEnabled: false,
        isRestricted: false,
        createdBy: roleUserIds.incident_commander,
      })
      .returning();
    tlpRedIncidentId = redInc!.id;
    createdIncidentIds.push(tlpRedIncidentId);

    for (const role of ALL_ROLES) {
      await db.insert(incidentMemberships).values([
        { incidentId, userId: roleUserIds[role], role, grantedBy: roleUserIds.incident_commander },
        { incidentId: restrictedIncidentId, userId: roleUserIds[role], role, grantedBy: roleUserIds.incident_commander },
        { incidentId: tlpRedIncidentId, userId: roleUserIds[role], role, grantedBy: roleUserIds.incident_commander },
      ]);
    }

    const [ev] = await db
      .insert(evidenceItems)
      .values({
        incidentId,
        tagNumber: `EV-ITEM7-${suffix}`,
        title: "Amber evidence",
        what: "Amber evidence item",
        sourceSystem: "host-01",
        tlpLevel: "TLP:AMBER",
        objectKey: null,
        collectedBy: roleUserIds.evidence_custodian,
        currentCustodianId: roleUserIds.evidence_custodian,
        collectedAtClient: new Date(),
        whereLocation: "dc-1",
        howCollected: "manual",
        toolUsed: "dd",
      })
      .returning();
    evidenceId = ev!.id;

    const [redEv] = await db
      .insert(evidenceItems)
      .values({
        incidentId,
        tagNumber: `EV-ITEM7-RED-${suffix}`,
        title: "Red evidence",
        what: "Red evidence item",
        sourceSystem: "host-01",
        tlpLevel: "TLP:RED",
        collectedBy: roleUserIds.evidence_custodian,
        currentCustodianId: roleUserIds.evidence_custodian,
        collectedAtClient: new Date(),
        whereLocation: "dc-1",
        howCollected: "manual",
        toolUsed: "dd",
      })
      .returning();
    redEvidenceId = redEv!.id;

    const [redIoc] = await db
      .insert(iocs)
      .values({
        incidentId,
        type: "ip",
        value: "203.0.113.10",
        defangedValue: "203[.]0[.]113[.]10",
        tlpLevel: "TLP:AMBER+STRICT",
        createdBy: roleUserIds.responder,
      })
      .returning();
    redIocId = redIoc!.id;
  });

  afterAll(async () => {
    clearActingUser();
    // Leave evidence_items / audit_log intact (RESTRICT FK & tamper-evident chain).
  });

  it("enforces POST-only evidence download with purpose and blocks executive/external_party", async () => {
    expect((downloadRoute as Record<string, unknown>).GET).toBeUndefined();
    const postDownload = (downloadRoute as Record<string, (req: Request, ctx: { params: Promise<{ evidenceId: string }> }) => Promise<Response>>).POST;
    expect(typeof postDownload).toBe("function");

    const allowedDownloadRoles = new Set<OrgRole>([
      "incident_commander",
      "responder",
      "evidence_custodian",
      "legal_privacy",
    ]);

    for (const role of ALL_ROLES) {
      await actAsUser(roleUserIds[role]);
      const res = await postDownload!(
        new Request(`http://localhost:3000/api/evidence/${evidenceId}/download`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ purpose: "Forensic review" }),
        }),
        { params: Promise.resolve({ evidenceId }) }
      );
      if (allowedDownloadRoles.has(role)) {
        // 400 because objectKey is null, not 403
        expect(res.status).toBe(400);
      } else {
        expect(res.status).toBe(403);
      }
    }
  });

  it("enforces role matrix across export-bundle, chat, contacts, and reports", async () => {
    const matrix: Array<{
      role: OrgRole;
      exportStatus: number;
      chatStatus: number;
      contactsStatus: number;
      reportGenStatus: number;
      reportApproveStatus: number;
    }> = [
      { role: "administrator", exportStatus: 403, chatStatus: 201, contactsStatus: 200, reportGenStatus: 403, reportApproveStatus: 403 },
      { role: "incident_commander", exportStatus: 200, chatStatus: 201, contactsStatus: 200, reportGenStatus: 201, reportApproveStatus: 404 },
      { role: "responder", exportStatus: 403, chatStatus: 201, contactsStatus: 200, reportGenStatus: 403, reportApproveStatus: 403 },
      { role: "evidence_custodian", exportStatus: 200, chatStatus: 201, contactsStatus: 200, reportGenStatus: 201, reportApproveStatus: 403 },
      { role: "scribe", exportStatus: 403, chatStatus: 201, contactsStatus: 200, reportGenStatus: 201, reportApproveStatus: 403 },
      { role: "legal_privacy", exportStatus: 200, chatStatus: 201, contactsStatus: 200, reportGenStatus: 201, reportApproveStatus: 404 },
      { role: "communications", exportStatus: 403, chatStatus: 201, contactsStatus: 200, reportGenStatus: 403, reportApproveStatus: 403 },
      { role: "executive", exportStatus: 403, chatStatus: 403, contactsStatus: 403, reportGenStatus: 403, reportApproveStatus: 403 },
      { role: "external_party", exportStatus: 403, chatStatus: 403, contactsStatus: 403, reportGenStatus: 403, reportApproveStatus: 403 },
    ];

    for (const row of matrix) {
      await actAsUser(roleUserIds[row.role]);

      const expRes = await exportBundleGet(
        new Request(`http://localhost:3000/api/incidents/${incidentId}/export-bundle`),
        { params: Promise.resolve({ id: incidentId }) }
      );
      expect(expRes.status, `export ${row.role}`).toBe(row.exportStatus);

      const chatRes = await chatPost(
        new Request(`http://localhost:3000/api/incidents/${incidentId}/chat`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ body: `Hello from ${row.role}` }),
        }),
        { params: Promise.resolve({ id: incidentId }) }
      );
      expect(chatRes.status, `chat ${row.role}`).toBe(row.chatStatus);

      const conRes = await contactsGet();
      expect(conRes.status, `contacts ${row.role}`).toBe(row.contactsStatus);

      const repGenRes = await reportsPost(
        new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ action: "generate", reportType: "executive_summary" }),
        }),
        { params: Promise.resolve({ id: incidentId }) }
      );
      expect(repGenRes.status, `reportGen ${row.role}`).toBe(row.reportGenStatus);

      const repAppRes = await reportsPost(
        new Request(`http://localhost:3000/api/incidents/${incidentId}/reports`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: "approve",
            reportId: "00000000-0000-0000-0000-000000000000",
          }),
        }),
        { params: Promise.resolve({ id: incidentId }) }
      );
      expect(repAppRes.status, `reportApprove ${row.role}`).toBe(row.reportApproveStatus);
    }
  });

  it("blocks external_party from TLP:RED and TLP:AMBER+STRICT incidents, evidence, and IOCs", async () => {
    await actAsUser(roleUserIds.external_party);

    const redIncRes = await incidentGet(
      new Request(`http://localhost:3000/api/incidents/${tlpRedIncidentId}`),
      { params: Promise.resolve({ id: tlpRedIncidentId }) }
    );
    expect(redIncRes.status).toBe(404);

    const restIncRes = await incidentGet(
      new Request(`http://localhost:3000/api/incidents/${restrictedIncidentId}`),
      { params: Promise.resolve({ id: restrictedIncidentId }) }
    );
    expect(restIncRes.status).toBe(404);

    const evRes = await evidenceGet(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/evidence`),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(evRes.status).toBe(200);
    const evData = await evRes.json();
    expect(evData.items.some((e: { id: string }) => e.id === redEvidenceId)).toBe(false);
    expect(evData.items.some((e: { id: string }) => e.id === evidenceId)).toBe(true);

    const iocRes = await iocsGet(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/iocs`),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(iocRes.status).toBe(200);
    const iocData = await iocRes.json();
    expect(iocData.iocs.some((i: { id: string }) => i.id === redIocId)).toBe(false);
  });

  it("restricts AI enablement to incident_commander and enforces previewHash + restricted redaction", async () => {
    // Responder cannot enable AI
    await actAsUser(roleUserIds.responder);
    const respPatch = await incidentPatch(
      new Request(`http://localhost:3000/api/incidents/${incidentId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ version: 1, aiEnabled: true }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(respPatch.status).toBe(403);

    // Incident commander can enable AI
    await actAsUser(roleUserIds.incident_commander);
    const icPatch = await incidentPatch(
      new Request(`http://localhost:3000/api/incidents/${incidentId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ version: 1, aiEnabled: true }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(icPatch.status).toBe(200);

    // Restricted incident cannot turn off redaction
    const restAi = await aiPost(
      new Request(`http://localhost:3000/api/incidents/${restrictedIncidentId}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "preview",
          featureKey: "summary",
          prompt: "Summarise this incident",
          redactSensitive: false,
        }),
      }),
      { params: Promise.resolve({ id: restrictedIncidentId }) }
    );
    expect(restAi.status).toBe(403);

    // Preview returns previewHash, execute without matching previewHash fails
    const previewRes = await aiPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "preview",
          featureKey: "summary",
          prompt: "Summarise this incident",
          redactSensitive: true,
        }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(previewRes.status).toBe(200);
    const previewData = await previewRes.json();
    expect(previewData.preview.previewHash).toMatch(/^[a-f0-9]{64}$/);

    const badExecRes = await aiPost(
      new Request(`http://localhost:3000/api/incidents/${incidentId}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: "execute",
          featureKey: "summary",
          prompt: "Summarise this incident",
          redactSensitive: true,
          previewHash: "0".repeat(64),
        }),
      }),
      { params: Promise.resolve({ id: incidentId }) }
    );
    expect(badExecRes.status).toBe(400);
  });
});
