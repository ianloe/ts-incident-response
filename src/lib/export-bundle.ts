import crypto from "node:crypto";
import JSZip from "jszip";
import { sha256Hex } from "./crypto";

export interface BundleEvidenceEntry {
  id: string;
  tagNumber: string;
  filename: string;
  sha256Expected: string;
  bytes: Buffer;
}

function getExportSigningKeys(): {
  privateKey: crypto.KeyObject;
  publicKeyPem: string;
  fingerprintSha256: string;
} {
  const pemEnv = process.env.EXPORT_SIGNING_PRIVATE_KEY;
  let privateKey: crypto.KeyObject;
  if (pemEnv && pemEnv.includes("BEGIN")) {
    privateKey = crypto.createPrivateKey(pemEnv.replace(/\\n/g, "\n"));
  } else {
    const rawSecret =
      process.env.EXPORT_SIGNING_SECRET ?? process.env.AUDIT_SIGNING_SECRET;
    if (!rawSecret && process.env.NODE_ENV === "production") {
      throw new Error(
        "Missing EXPORT_SIGNING_PRIVATE_KEY or EXPORT_SIGNING_SECRET in production"
      );
    }
    const seed32 = crypto
      .createHash("sha256")
      .update(rawSecret ?? "dev-export-signing-secret-do-not-use-in-prod")
      .digest();
    // RFC 8410 PKCS#8 DER prefix for Ed25519 private key
    const pkcs8Der = Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      seed32,
    ]);
    privateKey = crypto.createPrivateKey({
      key: pkcs8Der,
      format: "der",
      type: "pkcs8",
    });
  }

  const publicKey = crypto.createPublicKey(privateKey);
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  const publicKeyPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const fingerprintSha256 = sha256Hex(spkiDer);

  return { privateKey, publicKeyPem, fingerprintSha256 };
}

export function getExportSigningPublicKey(): {
  publicKeyPem: string;
  fingerprintSha256: string;
} {
  const { publicKeyPem, fingerprintSha256 } = getExportSigningKeys();
  return { publicKeyPem, fingerprintSha256 };
}

export async function buildEvidenceExportBundle(params: {
  incidentRef: string;
  tlpLevel: string;
  evidence: BundleEvidenceEntry[];
  custodyLedger: unknown[];
}): Promise<{ zipBuffer: Buffer; bundleSha256: string }> {
  const zip = new JSZip();
  const { privateKey, publicKeyPem, fingerprintSha256 } = getExportSigningKeys();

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

  const custodyLedgerJson = JSON.stringify(params.custodyLedger, null, 2);
  const custodyLedgerSha256 = sha256Hex(custodyLedgerJson);

  const manifest = {
    schemaVersion: "2.0",
    signatureAlgorithm: "Ed25519",
    signingKeyFingerprint: fingerprintSha256,
    incidentReference: params.incidentRef,
    tlpLevel: params.tlpLevel,
    exportedAtUtc: new Date().toISOString(),
    custodyLedgerSha256,
    iso27037Notice:
      "Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.",
    files: manifestEntries,
  };

  const manifestJson = JSON.stringify(manifest, null, 2);
  const manifestSig = crypto
    .sign(null, Buffer.from(manifestJson, "utf-8"), privateKey)
    .toString("base64");
  const custodyLedgerSig = crypto
    .sign(null, Buffer.from(custodyLedgerJson, "utf-8"), privateKey)
    .toString("base64");

  zip.file("manifest.json", manifestJson);
  zip.file("manifest.sig", `${manifestSig}\n`);
  zip.file("custody-ledger.json", custodyLedgerJson);
  zip.file("custody-ledger.sig", `${custodyLedgerSig}\n`);
  zip.file("public-key.pem", publicKeyPem);

  const verifyScriptSh = `#!/usr/bin/env sh
set -eu
python3 ./verify-bundle.py
`;

  const verifyScriptPy = `#!/usr/bin/env python3
import base64, hashlib, json, subprocess, sys, tempfile
from pathlib import Path

def verify_ed25519(pub_pem: Path, data_path: Path, sig_path: Path) -> bool:
    if not sig_path.exists():
        print(f"MISSING SIGNATURE: {sig_path}")
        return False
    sig_bytes = base64.b64decode(sig_path.read_text(encoding="utf-8").strip())
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(sig_bytes)
        sig_bin = Path(tf.name)
    try:
        res = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify",
                "-pubin", "-inkey", str(pub_pem),
                "-rawin", "-in", str(data_path),
                "-sigfile", str(sig_bin),
            ],
            capture_output=True,
            text=True,
        )
        return res.returncode == 0
    finally:
        sig_bin.unlink(missing_ok=True)

pub_pem = Path("public-key.pem")
if not pub_pem.exists():
    print("MISSING: public-key.pem")
    sys.exit(1)

manifest_path = Path("manifest.json")
ledger_path = Path("custody-ledger.json")
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

# Compute SPKI DER fingerprint from PEM
der_res = subprocess.run(
    ["openssl", "pkey", "-pubin", "-in", str(pub_pem), "-outform", "DER"],
    capture_output=True,
)
if der_res.returncode != 0:
    print("ERROR: Could not parse public-key.pem with openssl.")
    sys.exit(1)

key_fp = hashlib.sha256(der_res.stdout).hexdigest()
print(f"WARNING: Compare this signing key fingerprint with a trusted copy on the IR Command administrator screen: {key_fp}")

if manifest.get("signingKeyFingerprint") != key_fp:
    print("MISMATCH: manifest signingKeyFingerprint does not match public-key.pem")
    sys.exit(1)

if not verify_ed25519(pub_pem, manifest_path, Path("manifest.sig")):
    print("INVALID SIGNATURE: manifest.sig failed Ed25519 verification.")
    sys.exit(1)

if not verify_ed25519(pub_pem, ledger_path, Path("custody-ledger.sig")):
    print("INVALID SIGNATURE: custody-ledger.sig failed Ed25519 verification.")
    sys.exit(1)

actual_ledger_hash = hashlib.sha256(ledger_path.read_bytes()).hexdigest()
if actual_ledger_hash != manifest.get("custodyLedgerSha256"):
    print("MISMATCH: custody-ledger.json hash does not match manifest.")
    sys.exit(1)

failures = 0
expected_paths = set()
for entry in manifest.get("files", []):
    p = Path(entry["archivePath"])
    expected_paths.add(p.as_posix())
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

allowed_bundle_files = expected_paths | {
    "manifest.json",
    "manifest.sig",
    "custody-ledger.json",
    "custody-ledger.sig",
    "public-key.pem",
    "verify-bundle.sh",
    "verify-bundle.py",
}
for found in Path(".").rglob("*"):
    if found.is_file() and found.as_posix() not in allowed_bundle_files:
        print(f"EXTRA FILE: {found} is not listed in manifest.json")
        failures += 1

if failures:
    print(f"FAILED: {failures} integrity error(s) detected.")
    sys.exit(1)
print(f"SUCCESS: Ed25519 signatures and all {len(manifest.get('files', []))} evidence file(s) verified.")
`;

  zip.file("verify-bundle.sh", verifyScriptSh, { unixPermissions: "755" });
  zip.file("verify-bundle.py", verifyScriptPy, { unixPermissions: "755" });

  const zipBuffer = await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
  return {
    zipBuffer,
    bundleSha256: sha256Hex(zipBuffer),
  };
}
