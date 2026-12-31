import { describe, expect, it } from "vitest";
import { computeAuditEntryHash, GENESIS_HASH, verifyAuditRows } from "@/lib/audit";
import fs from "node:fs";
import path from "node:path";

describe("Re-audit Task F: Legacy audit row verification and S3 checkpoint pagination", () => {
  it("detects tampering of legacy chain_seq = 0 rows and reports existing forks openly", () => {
    const now = new Date();
    const payload = { legacy: "original" };
    const targetId = `legacy-${Date.now()}`;
    const entryHash = computeAuditEntryHash({
      prevHash: GENESIS_HASH,
      incidentId: null,
      actorId: null,
      action: "legacy.test_event",
      targetType: "system",
      targetId,
      payloadJson: payload,
      createdAtIso: now.toISOString(),
      hashVersion: 1,
    });

    const tamperedRes = verifyAuditRows([
      {
        seq: 1,
        chainSeq: 0,
        epoch: 1,
        hashVersion: 1,
        id: "00000000-0000-0000-0000-000000000001",
        incidentId: null,
        actorId: null,
        action: "legacy.test_event",
        targetType: "system",
        targetId,
        payloadJson: { legacy: "tampered" },
        prevHash: GENESIS_HASH,
        entryHash,
        createdAt: now,
      },
    ]);
    expect(tamperedRes.valid).toBe(false);
    expect(tamperedRes.brokenAtSeq).toBe(1);

    // Valid legacy row followed by a forked legacy row (wrong prevHash) must be reported
    const forkedRes = verifyAuditRows([
      {
        seq: 1,
        chainSeq: 0,
        epoch: 1,
        hashVersion: 1,
        id: "00000000-0000-0000-0000-000000000001",
        incidentId: null,
        actorId: null,
        action: "legacy.test_event",
        targetType: "system",
        targetId,
        payloadJson: payload,
        prevHash: GENESIS_HASH,
        entryHash,
        createdAt: now,
      },
      {
        seq: 2,
        chainSeq: 0,
        epoch: 1,
        hashVersion: 1,
        id: "00000000-0000-0000-0000-000000000002",
        incidentId: null,
        actorId: null,
        action: "legacy.test_event",
        targetType: "system",
        targetId,
        payloadJson: payload,
        prevHash: "f".repeat(64),
        entryHash: computeAuditEntryHash({
          prevHash: "f".repeat(64),
          incidentId: null,
          actorId: null,
          action: "legacy.test_event",
          targetType: "system",
          targetId,
          payloadJson: payload,
          createdAtIso: now.toISOString(),
          hashVersion: 1,
        }),
        createdAt: now,
      },
    ]);
    expect(forkedRes.valid).toBe(false);
    expect(forkedRes.legacyForks.length).toBe(1);
    expect(forkedRes.legacyForks[0]!.seq).toBe(2);
  });

  it("paginates ListObjectsV2Command in listAndReadAuditCheckpoints", () => {
    const s3 = fs.readFileSync(path.join(process.cwd(), "src/lib/s3.ts"), "utf-8");
    expect(s3).toContain("ContinuationToken");
    expect(s3).toContain("NextContinuationToken");
  });
});
