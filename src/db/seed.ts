import { drizzle } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { hash } from "@node-rs/argon2";
import { contacts, frameworks, playbooks, users } from "./schema";
import { and, eq } from "drizzle-orm";
import { STARTER_PLAYBOOKS } from "../lib/starter-playbooks";

async function seed() {
  const adminUrl = process.env.DATABASE_ADMIN_URL ?? process.env.DATABASE_URL;
  if (!adminUrl) {
    throw new Error("DATABASE_ADMIN_URL or DATABASE_URL must be set");
  }

  const pool = new Pool({ connectionString: adminUrl });
  const db = drizzle(pool);

  // Seed default best-practice frameworks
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
      description:
        "Information security incident management five-phase lifecycle.",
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

  // Seed initial out-of-band administrator only if no users exist
  const anyUser = await db.select({ id: users.id }).from(users).limit(1);
  if (anyUser.length === 0) {
    const initialEmail = process.env.SEED_ADMIN_EMAIL ?? "admin@ir-command.local";
    const initialPassword = process.env.SEED_ADMIN_PASSWORD ?? "ChangeMeImmediately!2026";
    const passwordHash = await hash(initialPassword, {
      memoryCost: 65536,
      timeCost: 3,
      parallelism: 1,
    });
    await db.insert(users).values({
      email: initialEmail,
      displayName: "System Administrator",
      passwordHash,
      orgRole: "administrator",
      timezone: "Asia/Singapore",
      isActive: true,
    });
    console.log(`Seeded initial administrator: ${initialEmail}`);
  }

  // Seed all 12 starter playbooks (version 1)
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

  // Seed default custom framework option
  const customFw = await db
    .select({ id: frameworks.id })
    .from(frameworks)
    .where(eq(frameworks.code, "custom"))
    .limit(1);
  if (customFw.length === 0) {
    await db.insert(frameworks).values({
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
    });
  }

  // Seed initial on-call contact entry if empty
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

  await pool.end();
  console.log("Seed complete.");
}

seed().catch((err) => {
  console.error("Seed failed:", err);
  process.exit(1);
});
