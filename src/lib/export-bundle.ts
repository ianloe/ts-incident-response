import JSZip from "jszip";
import { hmacSha256Hex, sha256Hex } from "./crypto";

export interface BundleEvidenceEntry {
  id: string;
  tagNumber: string;
  filename: string;
  sha256Expected: string;
  bytes: Buffer;
}

export async function buildEvidenceExportBundle(params: {
  incidentRef: string;
  tlpLevel: string;
  evidence: BundleEvidenceEntry[];
  custodyLedger: unknown[];
}): Promise<{ zipBuffer: Buffer; bundleSha256: string }> {
  const zip = new JSZip();

  const manifestEntries: Array<{
    id: string;
    tagNumber: string;
    archivePath: string;
    sha256: string;
    byteSize: number;
  }> = [];

  for (const item of params.evidence) {
    const safeName = item.filename.replace(/[^a-zA-Z0-9._-]/g, "_");
    const archivePath = `originals/${item.tagNumber}_${safeName}`;
    zip.file(archivePath, item.bytes);
    manifestEntries.push({
      id: item.id,
      tagNumber: item.tagNumber,
      archivePath,
      sha256: item.sha256Expected,
      byteSize: item.bytes.length,
    });
  }

  const manifest = {
    schemaVersion: "1.0",
    incidentReference: params.incidentRef,
    tlpLevel: params.tlpLevel,
    exportedAtUtc: new Date().toISOString(),
    iso27037Notice:
      "Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.",
    files: manifestEntries,
  };

  const manifestJson = JSON.stringify(manifest, null, 2);
  const manifestSig = hmacSha256Hex(manifestJson);

  zip.file("manifest.json", manifestJson);
  zip.file("manifest.sig", `${manifestSig}\n`);
  zip.file("custody-ledger.json", JSON.stringify(params.custodyLedger, null, 2));

  const verifyScriptSh = `#!/usr/bin/env sh
set -eu
python3 ./verify-bundle.py
`;

  const verifyScriptPy = `#!/usr/bin/env python3
import hashlib, json, sys
from pathlib import Path

manifest = json.loads(Path("manifest.json").read_text(encoding="utf-8"))
failures = 0
for entry in manifest.get("files", []):
    p = Path(entry["archivePath"])
    if not p.exists():
        print(f"MISSING: {p}")
        failures += 1
        continue
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    if actual != entry["sha256"]:
        print(f"MISMATCH: {p} expected={entry['sha256']} actual={actual}")
        failures += 1
    else:
        print(f"OK: {entry['tagNumber']} ({p})")

if failures:
    print(f"FAILED: {failures} file(s) failed integrity verification.")
    sys.exit(1)
print(f"SUCCESS: All {len(manifest.get('files', []))} evidence file(s) verified.")
`;

  zip.file("verify-bundle.sh", verifyScriptSh, { unixPermissions: "755" });
  zip.file("verify-bundle.py", verifyScriptPy, { unixPermissions: "755" });

  const zipBuffer = await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
  return {
    zipBuffer,
    bundleSha256: sha256Hex(zipBuffer),
  };
}
