import { describe, expect, it } from "vitest";
import { db } from "@/db";
import { auditLog } from "@/db/schema";
import { desc, eq } from "drizzle-orm";
import {
  appendAuditLog,
  publishAuditCheckpoint,
  verifyAuditChain,
} from "@/lib/audit";

describe("Item 10: Tamper-evident HMAC audit log and S3 Object Lock checkpoints", () => {
  it("uses versioned HMAC-SHA-256 (hashVersion=2) for new entries and verifies valid chain", async () => {
    const entry = await appendAuditLog({
      action: "item10.test_entry",
      targetType: "system",
      targetId: `item10-${Date.now()}`,
      payload: { test: true },
    });

    expect((entry as { hashVersion?: number }).hashVersion).toBe(2);

    const verification = await verifyAuditChain();
    expect(verification.valid).toBe(true);
  });

  it("publishes checkpoint to S3 Object Lock and detects deleting newest rows or rewriting chain", async () => {
    const firstEntry = await appendAuditLog({
      action: "item10.checkpoint_base",
      targetType: "system",
      targetId: `cp-base-${Date.now()}`,
    });
    expect(firstEntry.seq).toBeGreaterThan(0);

    const cp = await publishAuditCheckpoint();
    expect(cp).toBeTruthy();
    expect(cp!.storageStatus).toBe("locked_s3");

    // Verify passes right after checkpoint
    const validCheck = await verifyAuditChain();
    expect(validCheck.valid).toBe(true);

    // Append another entry, then simulate deleting it via admin connection (newest row deleted)
    const extra = await appendAuditLog({
      action: "item10.to_be_deleted",
      targetType: "system",
      targetId: `cp-del-${Date.now()}`,
    });
    const cp2 = await publishAuditCheckpoint();
    expect(cp2?.storageStatus).toBe("locked_s3");

    // Use DATABASE_ADMIN_URL to delete the newest row (since ir_app cannot delete audit_log)
    const { Pool } = await import("pg");
    const adminPool = new Pool({ connectionString: process.env.DATABASE_ADMIN_URL });
    try {
      await adminPool.query("DELETE FROM audit_log WHERE seq = $1", [extra.seq]);
      const afterDelete = await verifyAuditChain();
      expect(afterDelete.valid).toBe(false);
      expect(afterDelete.reason?.toLowerCase()).toContain("checkpoint");
    } finally {
      // Restore the deleted row so subsequent tests see a valid chain!
      await adminPool.query(
        `INSERT INTO audit_log (seq, chain_seq, epoch, hash_version, id, incident_id, actor_id, action, target_type, target_id, payload_json, prev_hash, entry_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
        [
          extra.seq,
          extra.chainSeq,
          extra.epoch,
          (extra as { hashVersion?: number }).hashVersion ?? 2,
          extra.id,
          extra.incidentId,
          extra.actorId,
          extra.action,
          extra.targetType,
          extra.targetId,
          JSON.stringify(extra.payloadJson),
          extra.prevHash,
          extra.entryHash,
          extra.createdAt,
        ]
      );
      await adminPool.end();
    }

    const restored = await verifyAuditChain();
    expect(restored.valid).toBe(true);
  });

  it("raises a visible warning and never uses local_only when S3 publish fails", async () => {
    const origEndpoint = process.env.S3_ENDPOINT;
    process.env.S3_ENDPOINT = "http://127.0.0.1:19999";
    try {
      const res = await publishAuditCheckpoint();
      expect(res).toBeTruthy();
      expect(res!.storageStatus).toBe("publish_failed");
      expect((res as { warning?: string }).warning).toBeTruthy();
    } finally {
      process.env.S3_ENDPOINT = origEndpoint;
    }
  });
});
