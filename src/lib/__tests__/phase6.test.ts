import { describe, expect, it } from "vitest";
import JSZip from "jszip";
import { generateA4IncidentPdf } from "../pdf-report";
import { buildEvidenceExportBundle } from "../export-bundle";
import { sha256Hex } from "../crypto";

describe("Phase 6 A4 PDF Reports & Offline Export Bundle", () => {
  it("renders a 50+ page A4 PDF report with valid PDF header and SHA-256", async () => {
    // Generate enough timeline entries to span 50+ A4 pages
    const timeline = Array.from({ length: 1600 }, (_, i) => ({
      eventTime: `2026-12-30T12:${String(i % 60).padStart(2, "0")}:00.000Z`,
      source: i % 2 === 0 ? "system" : "manual",
      summary: `Forensic observation #${i + 1} for S1234567A (responder@corp.local)`,
      actorName: "Responder One",
    }));

    const pdf = await generateA4IncidentPdf({
      reportType: "full_technical",
      version: 1,
      status: "draft",
      isRedacted: true,
      incident: {
        referenceCode: "INC-20261230-50PG",
        title: "Large Scale Incident Report Acceptance Test",
        summary: "Automated 50-page A4 rendering verification.",
        severity: "sev1_critical",
        tlpLevel: "TLP:AMBER",
        status: "active",
        currentPhase: "containment",
        declaredAt: "2026-12-30T12:00:00.000Z",
      },
      timeline,
      decisions: [],
      evidence: [],
      custody: [],
      iocs: [],
    });

    expect(pdf.buffer.subarray(0, 5).toString("utf8")).toBe("%PDF-");
    expect(pdf.pageCount).toBeGreaterThanOrEqual(50);
    expect(pdf.sha256).toHaveLength(64);
  });

  it("builds an evidence export bundle with manifest, signature, and offline verification scripts", async () => {
    const sampleBytes = Buffer.from("EVIDENCE_BYTES_PHASE6", "utf8");
    const expectedHash = sha256Hex(sampleBytes);

    const { zipBuffer, bundleSha256 } = await buildEvidenceExportBundle({
      incidentRef: "INC-20261230-ZIP",
      tlpLevel: "TLP:AMBER",
      evidence: [
        {
          id: "ev-1",
          tagNumber: "DIG-20261230-AAAA",
          filename: "auth.log",
          sha256Expected: expectedHash,
          bytes: sampleBytes,
        },
      ],
      custodyLedger: [{ action: "collect", actorName: "Custodian" }],
    });

    expect(bundleSha256).toHaveLength(64);
    const zip = await JSZip.loadAsync(zipBuffer);
    expect(zip.file("manifest.json")).not.toBeNull();
    expect(zip.file("manifest.sig")).not.toBeNull();
    expect(zip.file("custody-ledger.json")).not.toBeNull();
    expect(zip.file("verify-bundle.sh")).not.toBeNull();
    expect(zip.file("verify-bundle.py")).not.toBeNull();

    const manifestText = await zip.file("manifest.json")!.async("string");
    const manifest = JSON.parse(manifestText);
    expect(manifest.files[0].sha256).toBe(expectedHash);
  });
});
