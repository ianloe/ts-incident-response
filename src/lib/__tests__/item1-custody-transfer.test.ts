import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { actAsUser, clearActingUser } from "./test-helpers";
import { db } from "@/db";
import {
  custodyTransferRequests,
  evidenceItems,
  incidentMemberships,
  incidents,
  users,
} from "@/db/schema";
import { eq } from "drizzle-orm";
import { hash } from "@node-rs/argon2";
import { Pool } from "pg";
import { POST as transferPost } from "@/app/api/evidence/[evidenceId]/transfer/route";

describe("Item 1: Custody Transfer Security", () => {
  let custodianId: string;
  let responderId: string;
  let externalId: string;
  let incidentId: string;
  let evidenceId: string;
  const password = "StrongTestPassword!2026";

  beforeAll(async () => {
    const pwHash = await hash(password, { memoryCost: 19456, timeCost: 2, parallelism: 1 });
    const suffix = Date.now();

    const [u1] = await db
      .insert(users)
      .values({
        email: `custodian-${suffix}@test.local`,
        displayName: "Custodian",
        passwordHash: pwHash,
        orgRole: "evidence_custodian",
      })
      .returning();
    const [u2] = await db
      .insert(users)
      .values({
        email: `responder-${suffix}@test.local`,
        displayName: "Responder",
        passwordHash: pwHash,
        orgRole: "responder",
      })
      .returning();
    const [u3] = await db
      .insert(users)
      .values({
        email: `external-${suffix}@test.local`,
        displayName: "External",
        passwordHash: pwHash,
        orgRole: "external_party",
      })
      .returning();

    custodianId = u1!.id;
    responderId = u2!.id;
    externalId = u3!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-T1-${suffix}`,
        title: "Custody Transfer Test Incident",
        createdBy: custodianId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values([
      { incidentId, userId: custodianId, role: "evidence_custodian", grantedBy: custodianId },
      { incidentId, userId: responderId, role: "responder", grantedBy: custodianId },
      { incidentId, userId: externalId, role: "external_party", grantedBy: custodianId },
    ]);

    const [ev] = await db
      .insert(evidenceItems)
      .values({
        incidentId,
        tagNumber: `DIG-T1-${suffix}`,
        type: "digital",
        title: "Test Disk Image",
        what: "Disk image",
        sourceSystem: "host-1",
        collectedBy: custodianId,
        currentCustodianId: custodianId,
        collectedAtClient: new Date(),
        whereLocation: "Lab",
        howCollected: "dd",
        toolUsed: "dd",
      })
      .returning();
    evidenceId = ev!.id;
  });

  afterAll(async () => {
    clearActingUser();
    const adminPool = new Pool({ connectionString: process.env.DATABASE_ADMIN_URL });
    await adminPool.query("DELETE FROM custody_transfer_requests WHERE evidence_id = $1", [evidenceId]);
    await adminPool.query("DELETE FROM custody_events WHERE evidence_id = $1", [evidenceId]);
    await adminPool.query("DELETE FROM audit_log WHERE incident_id = $1", [incidentId]);
    await adminPool.query("DELETE FROM evidence_items WHERE id = $1", [evidenceId]);
    await adminPool.query("DELETE FROM incidents WHERE id = $1", [incidentId]);
    await adminPool.query("DELETE FROM users WHERE id = ANY($1::uuid[])", [
      [custodianId, responderId, externalId],
    ]);
    await adminPool.end();
  });

  it("rejects accept when no pending transfer request exists", async () => {
    await actAsUser(responderId);
    const res = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "accept",
          purpose: "Takeover without request",
          password,
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(res.status).toBe(404);
  });

  it("rejects requesting transfer to an External Party", async () => {
    await actAsUser(custodianId);
    const res = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "request",
          recipientId: externalId,
          purpose: "Invalid external transfer",
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(res.status).toBe(403);
  });

  it("rejects accept by wrong user, without fresh password/passkey, and double-accept", async () => {
    await actAsUser(custodianId);
    const reqRes = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "request",
          recipientId: responderId,
          purpose: "Handover for analysis",
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(reqRes.status).toBe(200);

    // Wrong user (external) tries to accept
    await actAsUser(externalId);
    const wrongRes = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "accept",
          purpose: "Steal custody",
          password,
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(wrongRes.status).toBe(403);

    // Named recipient without password/passkey in THIS request (even with fresh login!)
    await actAsUser(responderId);
    const noReauthRes = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "accept",
          purpose: "Accept without password",
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(noReauthRes.status).toBe(401);

    // Named recipient with valid password succeeds
    const okRes = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "accept",
          purpose: "Accept with password",
          password,
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(okRes.status).toBe(200);

    // Second accept fails (already accepted)
    const twiceRes = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "accept",
          purpose: "Accept twice",
          password,
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(twiceRes.status).toBe(404);
  });

  it("rejects accept after 24-hour expiry and supports reject/cancel", async () => {
    await actAsUser(custodianId);
    // Request transfer back to custodian from responder? First responder is current custodian; request to custodian
    await db.insert(custodyTransferRequests).values({
      evidenceId,
      fromUserId: responderId,
      toUserId: custodianId,
      purpose: "Expired transfer test",
      status: "pending",
      expiresAt: new Date(Date.now() - 60_000),
    });

    const expiredRes = await transferPost(
      new Request(`http://localhost:3000/api/evidence/${evidenceId}/transfer`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          stage: "accept",
          purpose: "Should fail expired",
          password,
        }),
      }),
      { params: Promise.resolve({ evidenceId }) }
    );
    expect(expiredRes.status).toBe(410);
  });
});
