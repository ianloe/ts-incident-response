import { describe, expect, it } from "vitest";
import { canonicalJson, computeAuditEntryHash, GENESIS_HASH } from "../audit";
import { decryptSecret, encryptSecret, sha256Hex } from "../crypto";
import { roleHasCapability } from "../rbac";

describe("Phase 1 Cryptographic & Audit Chain Primitives", () => {
  it("produces deterministic canonical JSON regardless of key order", () => {
    const a = canonicalJson({ b: 2, a: 1, nested: { y: true, x: "hi" } });
    const b = canonicalJson({ nested: { x: "hi", y: true }, a: 1, b: 2 });
    expect(a).toBe(b);
  });

  it("detects single-character tampering in audit entry hash computation", () => {
    const base = {
      prevHash: GENESIS_HASH,
      incidentId: "inc-1",
      actorId: "user-1",
      action: "incident.declared",
      targetType: "incident",
      targetId: "inc-1",
      payloadJson: { severity: "sev1_critical" },
      createdAtIso: "2026-12-30T12:00:00.000Z",
    };
    const originalHash = computeAuditEntryHash(base);
    const tamperedHash = computeAuditEntryHash({
      ...base,
      payloadJson: { severity: "sev2_high" },
    });
    expect(originalHash).toHaveLength(64);
    expect(originalHash).not.toBe(tamperedHash);
  });

  it("encrypts and decrypts secrets with AES-256-GCM", () => {
    const secret = "JBSWY3DPEHPK3PXP";
    const encrypted = encryptSecret(secret);
    expect(encrypted).not.toContain(secret);
    expect(decryptSecret(encrypted)).toBe(secret);
  });

  it("computes consistent SHA-256 hex digests", () => {
    expect(sha256Hex("ir-command")).toBe(
      sha256Hex(Buffer.from("ir-command", "utf8"))
    );
  });
});

describe("Phase 1 RBAC Capability Matrix", () => {
  it("grants custody transfer only to evidence_custodian", () => {
    expect(roleHasCapability("evidence_custodian", "evidence:custody_transfer")).toBe(true);
    expect(roleHasCapability("responder", "evidence:custody_transfer")).toBe(false);
    expect(roleHasCapability("executive", "evidence:custody_transfer")).toBe(false);
  });

  it("keeps executive strictly read-only", () => {
    expect(roleHasCapability("executive", "incident:view")).toBe(true);
    expect(roleHasCapability("executive", "incident:edit")).toBe(false);
    expect(roleHasCapability("executive", "evidence:collect")).toBe(false);
    expect(roleHasCapability("executive", "ai:use")).toBe(false);
  });
});
