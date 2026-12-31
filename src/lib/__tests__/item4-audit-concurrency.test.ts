import { describe, expect, it } from "vitest";
import { appendAuditLog, canonicalJson, verifyAuditChain } from "../audit";
import { db } from "@/db";
import { auditLog } from "@/db/schema";

describe("Item 4: Audit Chain Concurrency, Rollback Resilience & Canonical JSON", () => {
  it("treats undefined in canonicalJson identically to JSON/JSONB storage", () => {
    const withUndefined = { a: 1, b: undefined, arr: [1, undefined, "x"] };
    const storedEquivalent = JSON.parse(JSON.stringify(withUndefined));
    expect(canonicalJson(withUndefined)).toBe(canonicalJson(storedEquivalent));
  });

  it("handles 200 concurrent appends without forking the chain", async () => {
    await Promise.all(
      Array.from({ length: 200 }, (_, i) =>
        appendAuditLog({
          action: "test.concurrent_append",
          targetType: "system",
          targetId: `concurrent-${i}`,
          payload: { index: i, optional: undefined },
        })
      )
    );

    const res = await verifyAuditChain();
    expect(res.valid).toBe(true);
  });

  it("does not break chain verification after a forced rolled-back insert", async () => {
    await expect(
      db.transaction(async (tx) => {
        await tx.insert(auditLog).values({
          action: "test.rollback",
          targetType: "system",
          targetId: "rollback",
          prevHash: "0".repeat(64),
          entryHash: `rb-${Date.now()}`,
        });
        throw new Error("FORCED_ROLLBACK");
      })
    ).rejects.toThrow("FORCED_ROLLBACK");

    await appendAuditLog({
      action: "test.after_rollback",
      targetType: "system",
      targetId: "post-rollback",
    });

    const res = await verifyAuditChain();
    expect(res.valid).toBe(true);
  });
});
