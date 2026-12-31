import { describe, expect, it } from "vitest";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import JSZip from "jszip";
import { buildEvidenceExportBundle } from "@/lib/export-bundle";
import { sha256Hex } from "@/lib/crypto";

describe("Item 13: Ed25519 signed export bundle and verification script", () => {
  it("signs manifest and custody ledger with Ed25519 and verifies via verify-bundle.py", async () => {
    const mod = await import("@/lib/export-bundle");
    const getKey = (mod as Record<string, unknown>).getExportSigningPublicKey as
      | (() => { publicKeyPem: string; fingerprintSha256: string })
      | undefined;
    expect(typeof getKey).toBe("function");

    const { publicKeyPem, fingerprintSha256 } = getKey!();
    expect(publicKeyPem).toContain("BEGIN PUBLIC KEY");
    expect(fingerprintSha256).toMatch(/^[a-f0-9]{64}$/);

    const fileBytes = Buffer.from("forensic-image-sample");
    const { zipBuffer } = await buildEvidenceExportBundle({
      incidentRef: "INC-ITEM13-001",
      tlpLevel: "TLP:AMBER",
      evidence: [
        {
          id: "ev-1",
          tagNumber: "EV-001",
          filename: "disk.img",
          sha256Expected: sha256Hex(fileBytes),
          bytes: fileBytes,
        },
      ],
      custodyLedger: [{ id: "c-1", action: "collect", actorName: "Custodian" }],
    });

    const zip = await JSZip.loadAsync(zipBuffer);
    const manifestRaw = await zip.file("manifest.json")!.async("string");
    const manifest = JSON.parse(manifestRaw);
    expect(manifest.signingKeyFingerprint).toBe(fingerprintSha256);

    const manifestSigB64 = (await zip.file("manifest.sig")!.async("string")).trim();
    const ledgerRaw = await zip.file("custody-ledger.json")!.async("string");
    const ledgerSigFile = zip.file("custody-ledger.sig");
    expect(ledgerSigFile).toBeTruthy();
    const ledgerSigB64 = (await ledgerSigFile!.async("string")).trim();

    const pubKeyObj = crypto.createPublicKey(publicKeyPem);
    expect(
      crypto.verify(null, Buffer.from(manifestRaw, "utf-8"), pubKeyObj, Buffer.from(manifestSigB64, "base64"))
    ).toBe(true);
    expect(
      crypto.verify(null, Buffer.from(ledgerRaw, "utf-8"), pubKeyObj, Buffer.from(ledgerSigB64, "base64"))
    ).toBe(true);

    // Extract to temp dir and run verify-bundle.py if python3 + openssl are present
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ir-bundle-"));
    try {
      for (const [relPath, entry] of Object.entries(zip.files)) {
        if (entry.dir) continue;
        const fullPath = path.join(tmpDir, relPath);
        fs.mkdirSync(path.dirname(fullPath), { recursive: true });
        fs.writeFileSync(fullPath, await entry.async("nodebuffer"));
      }

      const verifyPy = fs.readFileSync(path.join(tmpDir, "verify-bundle.py"), "utf-8");
      expect(verifyPy.toLowerCase()).toContain("fingerprint");

      let hasPythonAndOpenssl = true;
      try {
        execFileSync("python3", ["--version"], { stdio: "ignore" });
        execFileSync("openssl", ["version"], { stdio: "ignore" });
      } catch {
        hasPythonAndOpenssl = false;
      }

      if (hasPythonAndOpenssl) {
        const out = execFileSync("python3", ["verify-bundle.py"], {
          cwd: tmpDir,
          encoding: "utf-8",
        });
        expect(out.toLowerCase()).toContain("fingerprint");

        // Extra file in originals/ must fail
        fs.writeFileSync(path.join(tmpDir, "originals/rogue.bin"), "rogue");
        expect(() =>
          execFileSync("python3", ["verify-bundle.py"], { cwd: tmpDir, stdio: "pipe" })
        ).toThrow();
        fs.unlinkSync(path.join(tmpDir, "originals/rogue.bin"));

        // Tampered signature must fail
        fs.writeFileSync(path.join(tmpDir, "manifest.sig"), "AAAA\n");
        expect(() =>
          execFileSync("python3", ["verify-bundle.py"], { cwd: tmpDir, stdio: "pipe" })
        ).toThrow();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
