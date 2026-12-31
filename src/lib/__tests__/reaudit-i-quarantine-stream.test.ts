import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { db } from "@/db";
import { evidenceItems, incidentMemberships, incidents, users } from "@/db/schema";
import { actAsUser, clearActingUser } from "./test-helpers";
import { POST as evidencePost } from "@/app/api/incidents/[id]/evidence/route";
import { POST as downloadPost } from "@/app/api/evidence/[evidenceId]/download/route";
import { putLockedEvidenceObject } from "@/lib/s3";
import { sha256Hex } from "@/lib/crypto";
import net from "node:net";

describe("Re-audit Task I: Evidence rescan, ClamAV StreamMaxLength, and chunked stream limit", () => {
  let userId = "";
  let incidentId = "";
  let quarantinedId = "";

  beforeAll(async () => {
    const suffix = Date.now();
    const [u] = await db
      .insert(users)
      .values({
        email: `reaudit-i-${suffix}@test.local`,
        displayName: "Task I Custodian",
        passwordHash: "hash",
        orgRole: "evidence_custodian",
        totpEnabled: true,
      })
      .returning();
    userId = u!.id;

    const [inc] = await db
      .insert(incidents)
      .values({
        referenceCode: `INC-REAUDIT-I-${suffix}`,
        title: "Task I Quarantine Test",
        summary: "Test",
        severity: "sev2_high",
        tlpLevel: "TLP:AMBER",
        status: "active",
        createdBy: userId,
      })
      .returning();
    incidentId = inc!.id;

    await db.insert(incidentMemberships).values({
      incidentId,
      userId,
      role: "evidence_custodian",
      grantedBy: userId,
    });

    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    const bytes = Buffer.from("clean-after-rescan");
    const put = await putLockedEvidenceObject({
      bucket,
      key: `reaudit-i/${suffix}/ev.bin`,
      body: bytes,
      contentType: "application/octet-stream",
      retainUntil: new Date(Date.now() + 86_400_000),
      legalHold: false,
    });

    const [ev] = await db
      .insert(evidenceItems)
      .values({
        incidentId,
        tagNumber: `EV-REAUDIT-I-${suffix}`,
        title: "Quarantined item",
        what: "Binary",
        sourceSystem: "host-1",
        collectedBy: userId,
        currentCustodianId: userId,
        collectedAtClient: new Date(),
        whereLocation: "dc-1",
        howCollected: "upload",
        toolUsed: "browser",
        sha256Server: sha256Hex(bytes),
        objectKey: `reaudit-i/${suffix}/ev.bin`,
        objectVersionId: put.versionId,
        scanStatus: "scan_unavailable",
      })
      .returning();
    quarantinedId = ev!.id;
  });

  afterAll(() => {
    clearActingUser();
  });

  it("allows rescanning quarantined evidence via /api/evidence/[id]/rescan and then downloading it", async () => {
    // Spin up a mock clamd that returns OK
    const clamdServer = net.createServer((socket) => {
      socket.on("data", (chunk: Buffer) => {
        if (chunk.indexOf(Buffer.from([0, 0, 0, 0])) >= 0) {
          socket.end("stream: OK\0");
        }
      });
    });
    await new Promise<void>((resolve) => clamdServer.listen(0, "127.0.0.1", resolve));
    const port = (clamdServer.address() as { port: number }).port;

    const origHost = process.env.CLAMD_HOST;
    const origPort = process.env.CLAMD_PORT;
    process.env.CLAMD_HOST = "127.0.0.1";
    process.env.CLAMD_PORT = String(port);

    try {
      await actAsUser(userId);
      const rescanMod = await import("@/app/api/evidence/[evidenceId]/rescan/route");
      const rescanRes = await rescanMod.POST(
        new Request(`http://localhost:3000/api/evidence/${quarantinedId}/rescan`, {
          method: "POST",
        }),
        { params: Promise.resolve({ evidenceId: quarantinedId }) }
      );
      expect(rescanRes.status).toBe(200);
      const rescanData = await rescanRes.json();
      expect(rescanData.scanStatus).toBe("clean");

      const dlRes = await downloadPost(
        new Request(`http://localhost:3000/api/evidence/${quarantinedId}/download`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ purpose: "Download after clean rescan" }),
        }),
        { params: Promise.resolve({ evidenceId: quarantinedId }) }
      );
      expect(dlRes.status).toBe(200);
    } finally {
      process.env.CLAMD_HOST = origHost;
      process.env.CLAMD_PORT = origPort;
      await new Promise<void>((resolve) => clamdServer.close(() => resolve()));
    }
  });

  it("enforces size limit while reading chunked body without Content-Length", async () => {
    await actAsUser(userId);
    const origMax = process.env.MAX_EVIDENCE_UPLOAD_BYTES;
    process.env.MAX_EVIDENCE_UPLOAD_BYTES = "1024";
    try {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new Uint8Array(600));
          controller.enqueue(new Uint8Array(600));
          controller.close();
        },
      });
      const req = new Request(`http://localhost:3000/api/incidents/${incidentId}/evidence`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: stream,
        duplex: "half",
      } as RequestInit);

      const res = await evidencePost(req, { params: Promise.resolve({ id: incidentId }) });
      expect(res.status).toBe(413);
    } finally {
      if (origMax === undefined) delete process.env.MAX_EVIDENCE_UPLOAD_BYTES;
      else process.env.MAX_EVIDENCE_UPLOAD_BYTES = origMax;
    }
  });

  it("configures ClamAV StreamMaxLength in docker-compose.yml", () => {
    const compose = fs.readFileSync(path.join(process.cwd(), "docker-compose.yml"), "utf-8");
    expect(compose).toContain("StreamMaxLength");
  });
});
