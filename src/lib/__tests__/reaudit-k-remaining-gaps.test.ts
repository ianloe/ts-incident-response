import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { buildEvidenceExportBundle } from "@/lib/export-bundle";
import { sha256Hex } from "@/lib/crypto";
import JSZip from "jszip";

describe("Re-audit Task K: Pending approvals API/UI, full export bundle scan, and untracked tsbuildinfo", () => {
  it("exports GET handler on /api/incidents/[id]/members and renders Pending Role Approvals in UI", async () => {
    const mod = await import("@/app/api/incidents/[id]/members/route");
    expect(typeof (mod as Record<string, unknown>).GET).toBe("function");

    const ui = fs.readFileSync(
      path.join(process.cwd(), "src/components/IncidentCollaborationPanel.tsx"),
      "utf-8"
    );
    expect(ui).toContain("Pending Role Approvals");
  });

  it("checks the entire bundle root (not only originals/) for unexpected files in verify-bundle.py", async () => {
    const fileBytes = Buffer.from("sample");
    const { zipBuffer } = await buildEvidenceExportBundle({
      incidentRef: "INC-K-001",
      tlpLevel: "TLP:AMBER",
      evidence: [
        {
          id: "ev-1",
          tagNumber: "EV-001",
          filename: "sample.bin",
          sha256Expected: sha256Hex(fileBytes),
          bytes: fileBytes,
        },
      ],
      custodyLedger: [],
    });

    const zip = await JSZip.loadAsync(zipBuffer);
    const verifyPy = await zip.file("verify-bundle.py")!.async("string");
    expect(verifyPy).toContain('Path(".").rglob("*")');
  });

  it("does not track tsconfig.tsbuildinfo in git", () => {
    try {
      const tracked = execFileSync("git", ["ls-files", "tsconfig.tsbuildinfo"], {
        encoding: "utf-8",
      }).trim();
      expect(tracked).toBe("");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        // git binary not present inside minimal node:24-alpine container
        const gi = fs.readFileSync(path.join(process.cwd(), ".gitignore"), "utf-8");
        expect(gi).toContain("tsconfig.tsbuildinfo");
        return;
      }
      throw err;
    }
  });
});
