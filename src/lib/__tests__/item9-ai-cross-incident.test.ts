import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { db } from "@/db";
import {
  aiInteractionLogs,
  incidentMemberships,
  incidents,
  users,
} from "@/db/schema";
import { eq } from "drizzle-orm";
import { actAsUser, clearActingUser } from "./test-helpers";
import { PATCH as aiPatch } from "@/app/api/incidents/[id]/ai/route";

describe("Item 9: Cross-incident AI acceptance", () => {
  let userId = "";
  let incidentAId = "";
  let incidentBId = "";
  let interactionAId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [u] = await db
      .insert(users)
      .values({
        email: `item9-${suffix}@example.com`,
        displayName: "Item9 IC",
        passwordHash: "hash",
        orgRole: "incident_commander",
        totpEnabled: true,
      })
      .returning();
    userId = u!.id;

    const [incA] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM9-A-${suffix}`,
        title: "Incident A",
        summary: "A",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        createdBy: userId,
      })
      .returning();
    incidentAId = incA!.id;

    const [incB] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-ITEM9-B-${suffix}`,
        title: "Incident B",
        summary: "B",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        createdBy: userId,
      })
      .returning();
    incidentBId = incB!.id;

    await db.insert(incidentMemberships).values([
      { incidentId: incidentAId, userId, role: "incident_commander", grantedBy: userId },
      { incidentId: incidentBId, userId, role: "incident_commander", grantedBy: userId },
    ]);

    const [logA] = await db
      .insert(aiInteractionLogs)
      .values({
        incidentId: incidentAId,
        userId,
        featureKey: "summary",
        model: "test-model",
        promptSha256: "a".repeat(64),
        citedRecordIds: [],
        responseText: "Advisory for A",
        tokensIn: 10,
        tokensOut: 10,
        acceptedByUser: false,
      })
      .returning();
    interactionAId = logA!.id;
  });

  afterAll(async () => {
    clearActingUser();
  });

  it("does not mutate an AI interaction belonging to a different incident", async () => {
    await actAsUser(userId);
    const res = await aiPatch(
      new Request(`http://localhost:3000/api/incidents/${incidentBId}/ai`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ interactionId: interactionAId }),
      }),
      { params: Promise.resolve({ id: incidentBId }) }
    );
    expect(res.status).toBe(404);

    const [row] = await db
      .select()
      .from(aiInteractionLogs)
      .where(eq(aiInteractionLogs.id, interactionAId))
      .limit(1);
    expect(row?.acceptedByUser).toBe(false);
    expect(row?.acceptedAt).toBeNull();
  });
});
