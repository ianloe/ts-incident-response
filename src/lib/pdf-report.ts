import PDFDocument from "pdfkit";
import { redactSensitiveText } from "./ai-redact";
import { sha256Hex } from "./crypto";

export type ReportType =
  | "executive_summary"
  | "full_technical"
  | "chain_of_custody"
  | "regulator_notification"
  | "post_incident_review";

export interface ReportDataPayload {
  reportType: ReportType;
  version: number;
  status: "draft" | "approved";
  approvedByName?: string | null;
  approvedAtIso?: string | null;
  isRedacted: boolean;
  incident: {
    referenceCode: string;
    title: string;
    summary: string;
    severity: string;
    tlpLevel: string;
    status: string;
    currentPhase: string;
    declaredAt: string;
    containedAt?: string | null;
    recoveredAt?: string | null;
  };
  timeline: Array<{ eventTime: string; source: string; summary: string; actorName: string }>;
  decisions: Array<{ decidedAt: string; decision: string; rationale: string; approvedByName: string }>;
  evidence: Array<{
    tagNumber: string;
    type: string;
    title: string;
    sha256Server: string | null;
    collectedAtServer: string;
    legalHold: boolean;
  }>;
  custody: Array<{
    occurredAt: string;
    action: string;
    actorName: string;
    purpose: string;
    sha256AtEvent: string | null;
  }>;
  iocs: Array<{ type: string; defangedValue: string; tlpLevel: string; confidence: number }>;
  pir?: {
    rootCause: string;
    lessonsLearned: string;
    recommendations: string;
  } | null;
}

const REPORT_TITLES: Record<ReportType, string> = {
  executive_summary: "Executive Summary Report",
  full_technical: "Full Technical Incident Report",
  chain_of_custody: "Chain of Custody Certificate",
  regulator_notification: "Regulator Notification Draft",
  post_incident_review: "Post-Incident Review Report",
};

export async function generateA4IncidentPdf(
  input: ReportDataPayload
): Promise<{ buffer: Buffer; sha256: string; pageCount: number }> {
  const maybeRedact = (text: string) =>
    input.isRedacted ? redactSensitiveText(text) : text;

  const doc = new PDFDocument({
    size: "A4", // 595.28 x 841.89 pt (210 x 297 mm)
    margins: { top: 68, bottom: 60, left: 50, right: 50 },
    bufferPages: true,
    info: {
      Title: `${input.incident.referenceCode} - ${REPORT_TITLES[input.reportType]}`,
      Author: "IR Command (Ian Loe, Tactics Solutions)",
    },
  });

  const chunks: Buffer[] = [];
  doc.on("data", (c: Buffer) => chunks.push(c));

  const tocEntries: Array<{ title: string; page: number }> = [];
  const addSection = (heading: string, renderBody: () => void) => {
    const pageIndex = doc.bufferedPageRange().count;
    tocEntries.push({ title: heading, page: pageIndex + 1 });
    doc.font("Helvetica-Bold").fontSize(13).fillColor("#0f172a").text(heading);
    doc.moveDown(0.4);
    doc.font("Helvetica").fontSize(10).fillColor("#1e293b");
    renderBody();
    doc.moveDown(1);
  };

  // Cover & Table of Contents placeholder page
  doc.font("Helvetica-Bold").fontSize(20).fillColor("#0f172a").text("IR Command");
  doc.font("Helvetica").fontSize(11).fillColor("#475569").text("Tactics Solutions | Incident Response Report");
  doc.moveDown(0.8);
  doc.font("Helvetica-Bold").fontSize(16).fillColor("#0f172a").text(REPORT_TITLES[input.reportType]);
  doc.moveDown(0.4);
  doc.font("Helvetica").fontSize(10).text(`Reference: ${input.incident.referenceCode}`);
  doc.text(`Title: ${maybeRedact(input.incident.title)}`);
  doc.text(`Severity: ${input.incident.severity} | Status: ${input.incident.status} | Phase: ${input.incident.currentPhase}`);
  doc.text(`Classification: ${input.incident.tlpLevel} | Version: v${input.version} (${input.status.toUpperCase()})`);
  if (input.isRedacted) {
    doc.text("Variant: REDACTED (personal data and secrets masked)");
  }
  if (input.status === "approved" && input.approvedByName) {
    doc.text(`Approved by: ${input.approvedByName} at ${input.approvedAtIso ?? ""}`);
  }
  doc.moveDown(0.8);
  doc
    .font("Helvetica-Oblique")
    .fontSize(9)
    .fillColor("#475569")
    .text(
      "ISO/IEC 27037 Notice: Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility."
    );

  // Reserve Page 2 for Table of Contents
  doc.addPage();
  const tocPageIdx = doc.bufferedPageRange().count - 1;
  doc.font("Helvetica-Bold").fontSize(14).fillColor("#0f172a").text("Table of Contents");
  doc.moveDown(0.6);

  // Content starts on Page 3
  doc.addPage();

  addSection("1. Incident Summary & Impact", () => {
    doc.text(maybeRedact(input.incident.summary || "No summary recorded."));
    doc.moveDown(0.4);
    doc.text(`Declared (UTC): ${input.incident.declaredAt}`);
    if (input.incident.containedAt) doc.text(`Contained (UTC): ${input.incident.containedAt}`);
    if (input.incident.recoveredAt) doc.text(`Recovered (UTC): ${input.incident.recoveredAt}`);
  });

  if (input.reportType !== "chain_of_custody") {
    addSection("2. Actions & Decisions Log", () => {
      if (input.decisions.length === 0) {
        doc.text("No formal decisions recorded.");
      } else {
        for (const d of input.decisions) {
          doc.text(
            `[${d.decidedAt}] ${maybeRedact(d.decision)} (Approved by: ${d.approvedByName})`
          );
          doc.text(`  Rationale: ${maybeRedact(d.rationale)}`);
          doc.moveDown(0.2);
        }
      }
    });

    addSection("3. Incident Timeline", () => {
      if (input.timeline.length === 0) {
        doc.text("No timeline entries recorded.");
      } else {
        for (const t of input.timeline) {
          doc.text(
            `[${t.eventTime}] (${t.source}) ${maybeRedact(t.summary)} [${t.actorName}]`
          );
        }
      }
    });

    addSection("4. Indicators of Compromise (Defanged)", () => {
      if (input.iocs.length === 0) {
        doc.text("No indicators recorded.");
      } else {
        for (const i of input.iocs) {
          doc.text(`[${i.type}] ${i.defangedValue} (${i.tlpLevel}, confidence ${i.confidence}%)`);
        }
      }
    });
  }

  addSection("5. Evidence Register & SHA-256 Hashes", () => {
    if (input.evidence.length === 0) {
      doc.text("No evidence items recorded.");
    } else {
      for (const e of input.evidence) {
        doc.text(
          `${e.tagNumber} (${e.type}) | ${maybeRedact(e.title)} | Legal Hold: ${e.legalHold ? "YES" : "NO"}`
        );
        if (e.sha256Server) {
          doc.font("Courier").fontSize(8.5).text(`  SHA-256: ${e.sha256Server}`);
          doc.font("Helvetica").fontSize(10);
        }
      }
    }
  });

  if (input.reportType === "chain_of_custody" || input.reportType === "full_technical") {
    addSection("6. Chain of Custody Ledger", () => {
      if (input.custody.length === 0) {
        doc.text("No custody events recorded.");
      } else {
        for (const c of input.custody) {
          doc.text(`[${c.occurredAt}] ${c.action} by ${c.actorName}: ${maybeRedact(c.purpose)}`);
        }
      }
    });
  }

  if (
    input.reportType === "post_incident_review" ||
    input.reportType === "full_technical"
  ) {
    addSection("7. Root Cause, Lessons Learned & Recommendations", () => {
      doc.text(`Root Cause: ${maybeRedact(input.pir?.rootCause || "Pending post-incident review.")}`);
      doc.moveDown(0.3);
      doc.text(`Lessons Learned: ${maybeRedact(input.pir?.lessonsLearned || "Pending.")}`);
      doc.moveDown(0.3);
      doc.text(`Recommendations: ${maybeRedact(input.pir?.recommendations || "Pending.")}`);
    });
  }

  // Populate Table of Contents on Page 2
  const range = doc.bufferedPageRange();
  doc.switchToPage(tocPageIdx);
  doc.y = 100;
  doc.font("Helvetica").fontSize(10).fillColor("#1e293b");
  for (const item of tocEntries) {
    doc.text(`${item.title} ......................................... Page ${item.page}`);
    doc.moveDown(0.25);
  }

  // Add running headers, footers (TLP, version, page numbers), and DRAFT watermark to every page
  const totalPages = range.count;
  for (let i = 0; i < totalPages; i++) {
    doc.switchToPage(i);

    if (input.status === "draft") {
      doc.save();
      doc.rotate(-35, { origin: [297, 420] });
      doc
        .font("Helvetica-Bold")
        .fontSize(64)
        .fillColor("#cbd5e1")
        .opacity(0.28)
        .text("DRAFT", 140, 380);
      doc.restore();
    }

    // Header
    doc
      .font("Helvetica-Bold")
      .fontSize(8)
      .fillColor("#475569")
      .text(
        `${input.incident.tlpLevel} | ${input.incident.referenceCode} | Report v${input.version} (${input.status.toUpperCase()})`,
        50,
        24,
        { align: "center", width: 495 }
      );

    // Footer
    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#64748b")
      .text(
        `IR Command (Ian Loe, Tactics Solutions) | Page ${i + 1} of ${totalPages}`,
        50,
        805,
        { align: "center", width: 495 }
      );
  }

  doc.end();

  const buffer = await new Promise<Buffer>((resolve) => {
    doc.on("end", () => resolve(Buffer.concat(chunks)));
  });

  return {
    buffer,
    sha256: sha256Hex(buffer),
    pageCount: totalPages,
  };
}
