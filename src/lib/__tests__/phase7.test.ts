import { describe, expect, it } from "vitest";
import {
  decryptJsonWithWebCrypto,
  encryptJsonWithWebCrypto,
  enqueueOfflineAction,
} from "../offline-store";
import { sha256Hex } from "../crypto";

describe("Phase 7 Offline Encryption, Capture Hash & Revocation", () => {
  it("encrypts and decrypts offline payloads with Web Crypto AES-GCM", async () => {
    const key = await globalThis.crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"]
    );
    const original = { incidentId: "inc-1", note: "Confidential offline capture" };
    const encrypted = await encryptJsonWithWebCrypto(key, original);
    expect(encrypted.iv).toHaveLength(12);
    expect(encrypted.data.length).toBeGreaterThan(0);

    const decrypted = await decryptJsonWithWebCrypto<typeof original>(key, encrypted);
    expect(decrypted).toEqual(original);
  });

  it("fixes capture timestamp and SHA-256 at capture time when queuing offline", async () => {
    const rawBytes = new TextEncoder().encode("OFFLINE_EVIDENCE_PAYLOAD");
    const expectedHash = sha256Hex(Buffer.from(rawBytes));

    const item = await enqueueOfflineAction({
      url: "/api/incidents/inc-1/evidence",
      method: "POST",
      payload: { title: "Offline Capture" },
      rawBytesForHash: rawBytes,
    });

    expect(item.status).toBe("pending");
    expect(item.sha256AtCapture).toBe(expectedHash);
    expect(item.payload.sha256Client).toBe(expectedHash);
    expect(item.payload.collectedAtClient).toBe(item.capturedAtClient);
    expect(item.payload.isOfflineQueued).toBe(true);
  });
});
