import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { hash } from "@node-rs/argon2";
import {
  contacts,
  frameworks,
  playbooks,
  regulatoryTemplates,
  users,
} from "./schema";
import { and, eq } from "drizzle-orm";
import { STARTER_PLAYBOOKS } from "../lib/starter-playbooks";

export async function seedDatabase(options?: {
  adminEmail?: string;
  adminPassword?: string;
}) {
  const adminUrl = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL;
  if (!adminUrl) {
    throw new Error("DATABASE_ADMIN_URL or DATABASE_URL must be set");
  }

  const initialPassword = options?.adminPassword ?? process.env.SEED_ADMIN_PASSWORD ?? "";
  if (!initialPassword || initialPassword.length < 14) {
    throw new Error(
      "SEED_ADMIN_PASSWORD must be set and at least 14 characters long."
    );
  }

  const pool = new Pool({ connectionString: adminUrl });
  const db = drizzle(pool);

  try {
    const defaultFrameworks = [
      {
        code: "nist_800_61_r3",
        name: "NIST SP 800-61 Rev. 3 (CSF 2.0)",
        description:
          "NIST Computer Security Incident Handling Guide Rev. 3 aligned to NIST Cybersecurity Framework 2.0 functions.",
        isDefault: true,
        phasesJson: [
          { key: "govern_prepare", label: "Govern & Prepare", canonicalPhase: "preparation", order: 1 },
          { key: "identify_detect", label: "Identify & Detect", canonicalPhase: "detection", order: 2 },
          { key: "respond_contain", label: "Respond & Contain", canonicalPhase: "containment", order: 3 },
          { key: "recover", label: "Recover", canonicalPhase: "recovery", order: 4 },
          { key: "post_incident", label: "Post-Incident Review", canonicalPhase: "lessons", order: 5 },
        ],
      },
      {
        code: "sans_picerl",
        name: "SANS PICERL",
        description:
          "SANS Incident Handler's Handbook six-phase model: Preparation, Identification, Containment, Eradication, Recovery, Lessons Learned.",
        isDefault: false,
        phasesJson: [
          { key: "preparation", label: "Preparation", canonicalPhase: "preparation", order: 1 },
          { key: "identification", label: "Identification", canonicalPhase: "detection", order: 2 },
          { key: "containment", label: "Containment", canonicalPhase: "containment", order: 3 },
          { key: "eradication", label: "Eradication", canonicalPhase: "eradication", order: 4 },
          { key: "recovery", label: "Recovery", canonicalPhase: "recovery", order: 5 },
          { key: "lessons_learned", label: "Lessons Learned", canonicalPhase: "lessons", order: 6 },
        ],
      },
      {
        code: "iso_27035",
        name: "ISO/IEC 27035",
        description: "Information security incident management five-phase lifecycle.",
        isDefault: false,
        phasesJson: [
          { key: "plan_prepare", label: "Plan and Prepare", canonicalPhase: "preparation", order: 1 },
          { key: "detection_reporting", label: "Detection and Reporting", canonicalPhase: "detection", order: 2 },
          { key: "assessment_decision", label: "Assessment and Decision", canonicalPhase: "detection", order: 3 },
          { key: "responses", label: "Responses", canonicalPhase: "containment", order: 4 },
          { key: "lessons_learnt", label: "Lessons Learnt", canonicalPhase: "lessons", order: 5 },
        ],
      },
      {
        code: "cisa",
        name: "CISA Cybersecurity Incident Response",
        description:
          "CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbook phases.",
        isDefault: false,
        phasesJson: [
          { key: "preparation", label: "Preparation", canonicalPhase: "preparation", order: 1 },
          { key: "detection_analysis", label: "Detection and Analysis", canonicalPhase: "detection", order: 2 },
          { key: "containment", label: "Containment", canonicalPhase: "containment", order: 3 },
          { key: "eradication_recovery", label: "Eradication and Recovery", canonicalPhase: "recovery", order: 4 },
          { key: "post_incident", label: "Post-Incident Activity", canonicalPhase: "lessons", order: 5 },
        ],
      },
      {
        code: "custom",
        name: "Custom Organisation Framework",
        description: "Organisation-defined response phases mapped to the canonical IR taxonomy.",
        isDefault: false,
        phasesJson: [
          { key: "prepare", label: "Prepare", canonicalPhase: "preparation", order: 1 },
          { key: "detect", label: "Detect", canonicalPhase: "detection", order: 2 },
          { key: "contain", label: "Contain", canonicalPhase: "containment", order: 3 },
          { key: "eradicate", label: "Eradicate", canonicalPhase: "eradication", order: 4 },
          { key: "recover", label: "Recover", canonicalPhase: "recovery", order: 5 },
          { key: "review", label: "Review", canonicalPhase: "lessons", order: 6 },
        ],
      },
    ];

    for (const fw of defaultFrameworks) {
      const existing = await db
        .select({ id: frameworks.id })
        .from(frameworks)
        .where(eq(frameworks.code, fw.code))
        .limit(1);
      if (existing.length === 0) {
        await db.insert(frameworks).values(fw);
      }
    }

    const anyUser = await db.select({ id: users.id }).from(users).limit(1);
    if (anyUser.length === 0) {
      const initialEmail =
        options?.adminEmail ?? process.env.SEED_ADMIN_EMAIL ?? "admin@ir-command.local";
      const passwordHash = await hash(initialPassword, {
        memoryCost: 65536,
        timeCost: 3,
        parallelism: 1,
      });
      await db.insert(users).values({
        email: initialEmail.trim().toLowerCase(),
        displayName: "System Administrator",
        passwordHash,
        orgRole: "administrator",
        timezone: "Asia/Singapore",
        mustChangePassword: true,
        isActive: true,
      });
      console.log(`Seeded initial administrator: ${initialEmail}`);
    }

    for (const pb of STARTER_PLAYBOOKS) {
      const existing = await db
        .select({ id: playbooks.id })
        .from(playbooks)
        .where(and(eq(playbooks.slug, pb.slug), eq(playbooks.version, 1)))
        .limit(1);
      if (existing.length === 0) {
        await db.insert(playbooks).values({
          slug: pb.slug,
          version: 1,
          title: pb.title,
          incidentType: pb.incidentType,
          description: pb.description,
          stepsJson: pb.stepsJson,
          isPublished: true,
        });
      }
    }

    const anyContact = await db.select({ id: contacts.id }).from(contacts).limit(1);
    if (anyContact.length === 0) {
      await db.insert(contacts).values({
        name: "CSIRT Duty Lead",
        roleTitle: "Incident Commander (On-Call)",
        organisation: "Tactics Solutions",
        email: "csirt@ir-command.local",
        phone: "+65 6000 0000",
        onCallWindow: "24/7 Primary",
        isPrimaryOnCall: true,
      });
    }

    const regTemplates = [
      {
        code: "sg_pdpa_3d",
        name: "Singapore PDPA Breach Notification (PDPC)",
        jurisdiction: "Singapore",
        triggerDescription:
          "3 calendar days from assessing a data breach as notifiable (within 30-day assessment window).",
        deadlineHours: 72,
        amberThresholdPct: 50,
        redThresholdPct: 80,
        sourceUrl: "https://www.pdpc.gov.sg/help-and-resources/2021/01/data-breach-management-guide",
        lastVerifiedDate: "2026-12-30",
      },
      {
        code: "sg_csa_cii_2h",
        name: "Singapore Cybersecurity Act (CII Initial Report)",
        jurisdiction: "Singapore",
        triggerDescription:
          "Initial notification to CSA Commissioner within 2 hours of becoming aware of a prescribed CII incident.",
        deadlineHours: 2,
        amberThresholdPct: 50,
        redThresholdPct: 75,
        sourceUrl: "https://www.csa.gov.sg",
        lastVerifiedDate: "2026-12-30",
      },
      {
        code: "sg_mas_trm_1h",
        name: "MAS Technology Risk Management (Initial Notice)",
        jurisdiction: "Singapore",
        triggerDescription:
          "Notify MAS as soon as possible and no later than 1 hour after discovering a relevant incident.",
        deadlineHours: 1,
        amberThresholdPct: 50,
        redThresholdPct: 75,
        sourceUrl: "https://www.mas.gov.sg",
        lastVerifiedDate: "2026-12-30",
      },
      {
        code: "sg_mas_trm_14d",
        name: "MAS TRM Root Cause & Impact Report",
        jurisdiction: "Singapore",
        triggerDescription:
          "Submit comprehensive root cause and impact analysis report to MAS within 14 days of discovery.",
        deadlineHours: 336,
        amberThresholdPct: 60,
        redThresholdPct: 85,
        sourceUrl: "https://www.mas.gov.sg",
        lastVerifiedDate: "2026-12-30",
      },
      {
        code: "eu_gdpr_72h",
        name: "GDPR Supervisory Authority Notification (Art. 33)",
        jurisdiction: "European Union",
        triggerDescription:
          "Notify competent supervisory authority within 72 hours of becoming aware of a personal data breach, where feasible.",
        deadlineHours: 72,
        amberThresholdPct: 50,
        redThresholdPct: 80,
        sourceUrl: "https://gdpr-info.eu/art-33-gdpr/",
        lastVerifiedDate: "2026-12-30",
      },
    ];

    for (const rt of regTemplates) {
      const existing = await db
        .select({ id: regulatoryTemplates.id })
        .from(regulatoryTemplates)
        .where(eq(regulatoryTemplates.code, rt.code))
        .limit(1);
      if (existing.length === 0) {
        await db.insert(regulatoryTemplates).values(rt);
      }
    }
  } finally {
    await pool.end();
  }
}
