import { describe, expect, it } from "vitest";
import { getEvidenceObjectBytes, putLockedEvidenceObject } from "../s3";
import { sha256Hex } from "../crypto";
import crypto from "node:crypto";

const hasS3 = Boolean(process.env.S3_ENDPOINT && process.env.S3_ACCESS_KEY);

describe.skipIf(!hasS3)("Phase 2 RustFS Object Lock & Integrity Integration", () => {
  it("stores evidence with Object Lock and detects 1-byte tampering", async () => {
    const bucket = process.env.S3_BUCKET_EVIDENCE ?? "ir-evidence";
    const key = `test-evidence/${crypto.randomUUID()}.bin`;
    const original = Buffer.from("ORIGINAL_EVIDENCE_BYTES_FOR_CUSTODY_TEST", "utf8");
    const expectedHash = sha256Hex(original);

    const locked = await putLockedEvidenceObject({
      bucket,
      key,
      body: original,
      contentType: "application/octet-stream",
      retainUntil: new Date(Date.now() + 2 * 86_400_000),
      legalHold: false,
    });

    expect(locked.lockMode).toBe("COMPLIANCE");

    const retrieved = await getEvidenceObjectBytes(bucket, key);
    expect(sha256Hex(retrieved)).toBe(expectedHash);

    // Flip 1 byte in memory to verify integrity check catches single-byte alteration
    const altered = Buffer.from(retrieved);
    altered[0] = (altered[0]! ^ 0xff) & 0xff;
    expect(sha256Hex(altered)).not.toBe(expectedHash);
  });
});
