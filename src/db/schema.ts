import {
  pgTable,
  uuid,
  text,
  boolean,
  integer,
  bigserial,
  bigint,
  timestamp,
  jsonb,
  uniqueIndex,
  index,
  pgEnum,
} from "drizzle-orm/pg-core";
import { sql } from "drizzle-orm";

// --- Enums ---

export const orgRoleEnum = pgEnum("org_role", [
  "administrator",
  "incident_commander",
  "responder",
  "evidence_custodian",
  "scribe",
  "legal_privacy",
  "communications",
  "executive",
  "external_party",
]);

export const incidentSeverityEnum = pgEnum("incident_severity", [
  "sev1_critical",
  "sev2_high",
  "sev3_medium",
  "sev4_low",
]);

export const tlpLevelEnum = pgEnum("tlp_level", [
  "TLP:CLEAR",
  "TLP:GREEN",
  "TLP:AMBER",
  "TLP:AMBER+STRICT",
  "TLP:RED",
]);

export const incidentStatusEnum = pgEnum("incident_status", [
  "triage",
  "active",
  "contained",
  "eradicated",
  "recovered",
  "closed",
  "false_positive",
  "duplicate",
]);

// --- Identity & Out-of-Band Authentication ---

export const users = pgTable(
  "users",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    email: text("email").notNull(),
    displayName: text("display_name").notNull(),
    passwordHash: text("password_hash"),
    orgRole: orgRoleEnum("org_role").notNull().default("responder"),
    timezone: text("timezone").notNull().default("Asia/Singapore"),
    oidcSubject: text("oidc_subject"),
    oidcIssuer: text("oidc_issuer"),
    totpEnabled: boolean("totp_enabled").notNull().default(false),
    mustChangePassword: boolean("must_change_password").notNull().default(false),
    isActive: boolean("is_active").notNull().default(true),
    lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("users_email_idx").on(table.email),
    index("users_oidc_idx").on(table.oidcIssuer, table.oidcSubject),
  ]
);

export const webauthnCredentials = pgTable(
  "webauthn_credentials",
  {
    id: text("id").primaryKey(), // base64url credential ID
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    publicKey: text("public_key").notNull(), // base64url encoded COSE key
    counter: bigint("counter", { mode: "number" }).notNull().default(0),
    transports: jsonb("transports").$type<string[]>().default([]),
    deviceType: text("device_type").notNull().default("singleDevice"),
    backedUp: boolean("backed_up").notNull().default(false),
    label: text("label").notNull().default("Passkey"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  },
  (table) => [index("webauthn_user_idx").on(table.userId)]
);

export const totpSecrets = pgTable("totp_secrets", {
  userId: uuid("user_id")
    .primaryKey()
    .references(() => users.id, { onDelete: "cascade" }),
  encryptedSecret: text("encrypted_secret"),
  pendingEncryptedSecret: text("pending_encrypted_secret"),
  lastUsedCodeHash: text("last_used_code_hash"),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  verifiedAt: timestamp("verified_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

export const recoveryCodes = pgTable(
  "recovery_codes",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    codeHash: text("code_hash").notNull(),
    usedAt: timestamp("used_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("recovery_codes_user_idx").on(table.userId)]
);

export const authChallenges = pgTable("auth_challenges", {
  id: uuid("id").defaultRandom().primaryKey(),
  userId: uuid("user_id").references(() => users.id, { onDelete: "cascade" }),
  challenge: text("challenge").notNull(),
  purpose: text("purpose").notNull(), // webauthn_register | webauthn_auth | reauth
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

export const sessions = pgTable(
  "sessions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    mfaVerifiedAt: timestamp("mfa_verified_at", { withTimezone: true }),
    reauthVerifiedAt: timestamp("reauth_verified_at", { withTimezone: true }),
    userAgent: text("user_agent"),
    ipAddress: text("ip_address"),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    revokeReason: text("revoke_reason"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("sessions_token_hash_idx").on(table.tokenHash),
    index("sessions_user_idx").on(table.userId),
  ]
);

export const rateLimits = pgTable("rate_limits", {
  key: text("key").primaryKey(),
  attempts: integer("attempts").notNull().default(0),
  lockedUntil: timestamp("locked_until", { withTimezone: true }),
  windowResetAt: timestamp("window_reset_at", { withTimezone: true }).notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

// --- Frameworks & Incidents (Offline-ready concurrency & timestamps) ---

export const frameworks = pgTable(
  "frameworks",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    code: text("code").notNull(), // nist_800_61_r3 | sans_picerl | iso_27035 | cisa | custom
    name: text("name").notNull(),
    description: text("description").notNull(),
    phasesJson: jsonb("phases_json")
      .$type<Array<{ key: string; label: string; canonicalPhase: string; order: number }>>()
      .notNull(),
    isDefault: boolean("is_default").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("frameworks_code_idx").on(table.code)]
);

export const incidents = pgTable(
  "incidents",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    referenceCode: text("reference_code").notNull(),
    title: text("title").notNull(),
    summary: text("summary").notNull().default(""),
    incidentType: text("incident_type").notNull().default("general"),
    severity: incidentSeverityEnum("severity").notNull().default("sev2_high"),
    tlpLevel: tlpLevelEnum("tlp_level").notNull().default("TLP:AMBER"),
    status: incidentStatusEnum("status").notNull().default("triage"),
    isRestricted: boolean("is_restricted").notNull().default(false),
    isExercise: boolean("is_exercise").notNull().default(false),
    aiEnabled: boolean("ai_enabled").notNull().default(true),
    frameworkId: uuid("framework_id").references(() => frameworks.id),
    currentPhase: text("current_phase").notNull().default("preparation"),
    duplicateOfId: uuid("duplicate_of_id"),
    // Separate lifecycle timestamps (all UTC)
    occurredAt: timestamp("occurred_at", { withTimezone: true }),
    detectedAt: timestamp("detected_at", { withTimezone: true }),
    reportedAt: timestamp("reported_at", { withTimezone: true }),
    declaredAt: timestamp("declared_at", { withTimezone: true }).defaultNow().notNull(),
    containedAt: timestamp("contained_at", { withTimezone: true }),
    eradicatedAt: timestamp("eradicated_at", { withTimezone: true }),
    recoveredAt: timestamp("recovered_at", { withTimezone: true }),
    closedAt: timestamp("closed_at", { withTimezone: true }),
    // Offline & optimistic concurrency metadata
    version: integer("version").notNull().default(1),
    clientMutationId: text("client_mutation_id"),
    clientCreatedAt: timestamp("client_created_at", { withTimezone: true }),
    serverReceivedAt: timestamp("server_received_at", { withTimezone: true }).defaultNow().notNull(),
    clockDriftMs: integer("clock_drift_ms"),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("incidents_reference_code_idx").on(table.referenceCode),
    index("incidents_status_idx").on(table.status),
    index("incidents_restricted_idx").on(table.isRestricted),
  ]
);

export const incidentTimestampCorrections = pgTable(
  "incident_timestamp_corrections",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    fieldName: text("field_name").notNull(),
    oldValue: timestamp("old_value", { withTimezone: true }),
    newValue: timestamp("new_value", { withTimezone: true }).notNull(),
    reason: text("reason").notNull(),
    actorId: uuid("actor_id")
      .notNull()
      .references(() => users.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("ts_corrections_incident_idx").on(table.incidentId)]
);

export const incidentMemberships = pgTable(
  "incident_memberships",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    role: orgRoleEnum("role").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    grantedBy: uuid("granted_by")
      .notNull()
      .references(() => users.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("incident_memberships_unique_idx").on(table.incidentId, table.userId),
    index("incident_memberships_user_idx").on(table.userId),
  ]
);

export const memberRoleApprovals = pgTable(
  "member_role_approvals",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    targetUserId: uuid("target_user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    requestedRole: orgRoleEnum("requested_role").notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }),
    requestedBy: uuid("requested_by")
      .notNull()
      .references(() => users.id),
    approvedBy: uuid("approved_by").references(() => users.id),
    status: text("status").notNull().default("pending"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    resolvedAt: timestamp("resolved_at", { withTimezone: true }),
  },
  (table) => [
    index("member_role_approvals_incident_idx").on(table.incidentId, table.status),
  ]
);

// --- Append-only Hash-Chained Audit Log ---

export const auditLog = pgTable(
  "audit_log",
  {
    seq: bigserial("seq", { mode: "number" }).primaryKey(),
    chainSeq: bigint("chain_seq", { mode: "number" }).notNull().default(0),
    epoch: integer("epoch").notNull().default(1),
    hashVersion: integer("hash_version").notNull().default(1),
    id: uuid("id").defaultRandom().notNull(),
    incidentId: uuid("incident_id").references(() => incidents.id, { onDelete: "restrict" }),
    actorId: uuid("actor_id").references(() => users.id, { onDelete: "restrict" }),
    action: text("action").notNull(),
    targetType: text("target_type").notNull(),
    targetId: text("target_id").notNull(),
    payloadJson: jsonb("payload_json").$type<Record<string, unknown>>().notNull().default({}),
    prevHash: text("prev_hash").notNull(),
    entryHash: text("entry_hash").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("audit_log_entry_hash_idx").on(table.entryHash),
    uniqueIndex("audit_log_prev_hash_idx")
      .on(table.prevHash)
      .where(sql`${table.chainSeq} > 0`),
    index("audit_log_incident_idx").on(table.incidentId),
  ]
);

export const auditCheckpoints = pgTable("audit_checkpoints", {
  id: uuid("id").defaultRandom().primaryKey(),
  seqFrom: bigint("seq_from", { mode: "number" }).notNull(),
  seqTo: bigint("seq_to", { mode: "number" }).notNull(),
  headHash: text("head_hash").notNull(),
  hmacSignature: text("hmac_signature").notNull(),
  objectKey: text("object_key"),
  storageStatus: text("storage_status").notNull().default("local_only"), // local_only | locked_s3
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

// --- Phase 2: Evidence, Derived Objects, Custody Ledger & Disposal ---

export const evidenceTypeEnum = pgEnum("evidence_type", ["digital", "physical"]);

export const scanStatusEnum = pgEnum("scan_status", [
  "pending",
  "clean",
  "infected",
  "scan_unavailable",
]);

export const custodyActionEnum = pgEnum("custody_action", [
  "collect",
  "view",
  "download",
  "transfer_requested",
  "transfer_accepted",
  "analyse",
  "export",
  "release",
]);

export const disposalStatusEnum = pgEnum("disposal_status", [
  "pending",
  "approved_one",
  "approved_two",
  "executed",
  "rejected",
]);

export const evidenceItems = pgTable(
  "evidence_items",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    tagNumber: text("tag_number").notNull(),
    type: evidenceTypeEnum("type").notNull().default("digital"),
    tlpLevel: tlpLevelEnum("tlp_level").notNull().default("TLP:AMBER"),
    title: text("title").notNull(),
    what: text("what").notNull(),
    sourceSystem: text("source_system").notNull(),
    collectedBy: uuid("collected_by")
      .notNull()
      .references(() => users.id),
    currentCustodianId: uuid("current_custodian_id")
      .notNull()
      .references(() => users.id),
    collectedAtClient: timestamp("collected_at_client", { withTimezone: true }).notNull(),
    collectedAtServer: timestamp("collected_at_server", { withTimezone: true }).defaultNow().notNull(),
    clockDriftMs: integer("clock_drift_ms").notNull().default(0),
    clockDriftFlagged: boolean("clock_drift_flagged").notNull().default(false),
    clientTimezone: text("client_timezone").notNull().default("Asia/Singapore"),
    whereLocation: text("where_location").notNull(),
    howCollected: text("how_collected").notNull(),
    toolUsed: text("tool_used").notNull(),
    originalFilename: text("original_filename"),
    mimeType: text("mime_type"),
    byteSize: bigint("byte_size", { mode: "number" }).notNull().default(0),
    sha256Client: text("sha256_client"),
    sha256Server: text("sha256_server"),
    objectKey: text("object_key"),
    objectVersionId: text("object_version_id"),
    lockMode: text("lock_mode").default("COMPLIANCE"),
    retainUntil: timestamp("retain_until", { withTimezone: true }),
    legalHold: boolean("legal_hold").notNull().default(false),
    scanStatus: scanStatusEnum("scan_status").notNull().default("pending"),
    metadataJson: jsonb("metadata_json").$type<Record<string, unknown>>().notNull().default({}),
    isOfflineQueued: boolean("is_offline_queued").notNull().default(false),
    clientMutationId: text("client_mutation_id"),
    version: integer("version").notNull().default(1),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("evidence_tag_number_idx").on(table.tagNumber),
    index("evidence_incident_idx").on(table.incidentId),
  ]
);

export const evidenceDerivedObjects = pgTable(
  "evidence_derived_objects",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    parentEvidenceId: uuid("parent_evidence_id")
      .notNull()
      .references(() => evidenceItems.id, { onDelete: "restrict" }),
    kind: text("kind").notNull(), // preview | redacted | annotation
    description: text("description").notNull().default(""),
    objectKey: text("object_key").notNull(),
    objectVersionId: text("object_version_id"),
    mimeType: text("mime_type").notNull(),
    byteSize: bigint("byte_size", { mode: "number" }).notNull(),
    sha256: text("sha256").notNull(),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("derived_parent_idx").on(table.parentEvidenceId)]
);

export const evidenceScanResults = pgTable(
  "evidence_scan_results",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    evidenceId: uuid("evidence_id")
      .notNull()
      .references(() => evidenceItems.id, { onDelete: "restrict" }),
    scanStatus: scanStatusEnum("scan_status").notNull(),
    detail: text("detail").notNull().default(""),
    scannedBy: uuid("scanned_by")
      .notNull()
      .references(() => users.id),
    scannedAt: timestamp("scanned_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("evidence_scan_results_evidence_idx").on(table.evidenceId, table.scannedAt),
  ]
);

export const custodyEvents = pgTable(
  "custody_events",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    evidenceId: uuid("evidence_id")
      .notNull()
      .references(() => evidenceItems.id, { onDelete: "restrict" }),
    action: custodyActionEnum("action").notNull(),
    actorId: uuid("actor_id")
      .notNull()
      .references(() => users.id),
    recipientId: uuid("recipient_id").references(() => users.id),
    recipientReauthAt: timestamp("recipient_reauth_at", { withTimezone: true }),
    purpose: text("purpose").notNull(),
    sha256AtEvent: text("sha256_at_event"),
    occurredAt: timestamp("occurred_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("custody_evidence_idx").on(table.evidenceId)]
);

export const custodyTransferRequests = pgTable(
  "custody_transfer_requests",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    evidenceId: uuid("evidence_id")
      .notNull()
      .references(() => evidenceItems.id, { onDelete: "restrict" }),
    fromUserId: uuid("from_user_id")
      .notNull()
      .references(() => users.id),
    toUserId: uuid("to_user_id")
      .notNull()
      .references(() => users.id),
    purpose: text("purpose").notNull(),
    status: text("status").notNull().default("pending"), // pending | accepted | rejected | cancelled | expired
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    resolvedAt: timestamp("resolved_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("custody_transfer_evidence_idx").on(table.evidenceId)]
);

export const evidenceDisposalRequests = pgTable(
  "evidence_disposal_requests",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    evidenceId: uuid("evidence_id")
      .notNull()
      .references(() => evidenceItems.id, { onDelete: "restrict" }),
    requestedBy: uuid("requested_by")
      .notNull()
      .references(() => users.id),
    reason: text("reason").notNull(),
    approver1Id: uuid("approver_1_id").references(() => users.id),
    approver1At: timestamp("approver_1_at", { withTimezone: true }),
    approver2Id: uuid("approver_2_id").references(() => users.id),
    approver2At: timestamp("approver_2_at", { withTimezone: true }),
    status: disposalStatusEnum("status").notNull().default("pending"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("disposal_evidence_idx").on(table.evidenceId)]
);

// --- Phase 3: Playbook Engine, Timeline, Decisions, Tasks, Chat, Registers ---

export const playbooks = pgTable(
  "playbooks",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    slug: text("slug").notNull(),
    version: integer("version").notNull().default(1),
    title: text("title").notNull(),
    incidentType: text("incident_type").notNull(),
    description: text("description").notNull(),
    stepsJson: jsonb("steps_json")
      .$type<
        Array<{
          id: string;
          title: string;
          canonicalPhase: string;
          volatilityOrder?: number;
          destructiveWarning?: string;
          plainHelp: string;
          whyItMatters: string;
          fields: Array<{
            key: string;
            label: string;
            type: "text" | "textarea" | "select" | "checkbox";
            required: boolean;
            options?: string[];
          }>;
          branches?: Array<{ whenField: string; equals: string; nextStepId: string }>;
        }>
      >()
      .notNull(),
    isPublished: boolean("is_published").notNull().default(true),
    createdBy: uuid("created_by").references(() => users.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("playbooks_slug_version_idx").on(table.slug, table.version)]
);

export const playbookRuns = pgTable(
  "playbook_runs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    playbookId: uuid("playbook_id")
      .notNull()
      .references(() => playbooks.id),
    playbookVersion: integer("playbook_version").notNull(),
    currentStepId: text("current_step_id").notNull(),
    startedBy: uuid("started_by")
      .notNull()
      .references(() => users.id),
    version: integer("version").notNull().default(1),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("playbook_runs_incident_idx").on(table.incidentId)]
);

export const playbookStepResponses = pgTable(
  "playbook_step_responses",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    runId: uuid("run_id")
      .notNull()
      .references(() => playbookRuns.id, { onDelete: "cascade" }),
    stepId: text("step_id").notNull(),
    status: text("status").notNull().default("pending"), // pending | completed | skipped
    skipReason: text("skip_reason"),
    dataJson: jsonb("data_json").$type<Record<string, unknown>>().notNull().default({}),
    updatedBy: uuid("updated_by").references(() => users.id),
    version: integer("version").notNull().default(1),
    clientUpdatedAt: timestamp("client_updated_at", { withTimezone: true }),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("playbook_step_run_unique_idx").on(table.runId, table.stepId)]
);

export const timelineEntries = pgTable(
  "timeline_entries",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    source: text("source").notNull().default("manual"), // system | manual
    category: text("category").notNull().default("observation"),
    summary: text("summary").notNull(),
    details: text("details").notNull().default(""),
    eventTime: timestamp("event_time", { withTimezone: true }).notNull(),
    entryTime: timestamp("entry_time", { withTimezone: true }).defaultNow().notNull(),
    actorId: uuid("actor_id").references(() => users.id),
    version: integer("version").notNull().default(1),
  },
  (table) => [index("timeline_incident_idx").on(table.incidentId)]
);

export const decisions = pgTable(
  "decisions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    decision: text("decision").notNull(),
    rationale: text("rationale").notNull(),
    knownAtTheTime: text("known_at_the_time").notNull(),
    approvedBy: uuid("approved_by")
      .notNull()
      .references(() => users.id),
    decidedAt: timestamp("decided_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("decisions_incident_idx").on(table.incidentId)]
);

export const tasks = pgTable(
  "tasks",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    title: text("title").notNull(),
    description: text("description").notNull().default(""),
    assigneeId: uuid("assignee_id").references(() => users.id),
    status: text("status").notNull().default("open"), // open | in_progress | done | blocked
    dueAt: timestamp("due_at", { withTimezone: true }),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id),
    version: integer("version").notNull().default(1),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("tasks_incident_idx").on(table.incidentId)]
);

export const chatMessages = pgTable(
  "chat_messages",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    authorId: uuid("author_id")
      .notNull()
      .references(() => users.id),
    body: text("body").notNull(),
    mentionsJson: jsonb("mentions_json").$type<string[]>().notNull().default([]),
    isHandover: boolean("is_handover").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("chat_incident_idx").on(table.incidentId)]
);

export const iocs = pgTable(
  "iocs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    type: text("type").notNull(), // ipv4 | domain | url | sha256 | email | account
    value: text("value").notNull(),
    defangedValue: text("defanged_value").notNull(),
    tlpLevel: tlpLevelEnum("tlp_level").notNull().default("TLP:AMBER"),
    confidence: integer("confidence").notNull().default(75),
    notes: text("notes").notNull().default(""),
    createdBy: uuid("created_by")
      .notNull()
      .references(() => users.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("iocs_incident_idx").on(table.incidentId)]
);

export const affectedAssets = pgTable(
  "affected_assets",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    assetName: text("asset_name").notNull(),
    assetType: text("asset_type").notNull(), // host | account | cloud_tenant | application | device
    containmentStatus: text("containment_status").notNull().default("identified"), // identified | isolating | contained | eradicated | recovered
    owner: text("owner").notNull().default(""),
    notes: text("notes").notNull().default(""),
    version: integer("version").notNull().default(1),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("assets_incident_idx").on(table.incidentId)]
);

export const contacts = pgTable("contacts", {
  id: uuid("id").defaultRandom().primaryKey(),
  name: text("name").notNull(),
  roleTitle: text("role_title").notNull(),
  organisation: text("organisation").notNull().default("Internal"),
  email: text("email").notNull(),
  phone: text("phone").notNull().default(""),
  onCallWindow: text("on_call_window").notNull().default(""),
  isPrimaryOnCall: boolean("is_primary_on_call").notNull().default(false),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

// --- Phase 4: Regulatory Clocks, Notifications & Inbound Webhooks ---

export const regulatoryTemplates = pgTable(
  "regulatory_templates",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    code: text("code").notNull(),
    name: text("name").notNull(),
    jurisdiction: text("jurisdiction").notNull(),
    triggerDescription: text("trigger_description").notNull(),
    deadlineHours: integer("deadline_hours").notNull(),
    amberThresholdPct: integer("amber_threshold_pct").notNull().default(50),
    redThresholdPct: integer("red_threshold_pct").notNull().default(80),
    sourceUrl: text("source_url").notNull(),
    lastVerifiedDate: text("last_verified_date").notNull(),
    isActive: boolean("is_active").notNull().default(true),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("reg_templates_code_idx").on(table.code)]
);

export const regulatoryClocks = pgTable(
  "regulatory_clocks",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    templateId: uuid("template_id").references(() => regulatoryTemplates.id),
    title: text("title").notNull(),
    triggerEvent: text("trigger_event").notNull(),
    startedAt: timestamp("started_at", { withTimezone: true }).notNull(),
    deadlineAt: timestamp("deadline_at", { withTimezone: true }).notNull(),
    amberAt: timestamp("amber_at", { withTimezone: true }).notNull(),
    redAt: timestamp("red_at", { withTimezone: true }).notNull(),
    ownerId: uuid("owner_id").references(() => users.id),
    submittedAt: timestamp("submitted_at", { withTimezone: true }),
    submissionReference: text("submission_reference"),
    submissionEvidenceId: uuid("submission_evidence_id").references(() => evidenceItems.id),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("reg_clocks_incident_idx").on(table.incidentId)]
);

export const notificationChannels = pgTable("notification_channels", {
  id: uuid("id").defaultRandom().primaryKey(),
  name: text("name").notNull(),
  kind: text("kind").notNull(), // slack | teams | webhook | email_relay
  endpointUrl: text("endpoint_url").notNull(),
  encryptedSecret: text("encrypted_secret"),
  allowPrivateNetwork: boolean("allow_private_network").notNull().default(false),
  isEnabled: boolean("is_enabled").notNull().default(true),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

export const notificationsLog = pgTable(
  "notifications_log",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id").references(() => incidents.id, { onDelete: "cascade" }),
    channelId: uuid("channel_id").references(() => notificationChannels.id, {
      onDelete: "set null",
    }),
    eventType: text("event_type").notNull(),
    status: text("status").notNull(), // sent | failed | blocked_ssrf
    detail: text("detail").notNull().default(""),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("notif_log_incident_idx").on(table.incidentId)]
);

export const inboundWebhookEvents = pgTable(
  "inbound_webhook_events",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    deliveryId: text("delivery_id").notNull(),
    sourceSystem: text("source_system").notNull(),
    incidentId: uuid("incident_id").references(() => incidents.id, { onDelete: "set null" }),
    receivedAt: timestamp("received_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("inbound_webhook_delivery_idx").on(table.deliveryId)]
);

// --- Phase 5: AI Assistance & LLM Admin Panel ---

export const llmProviders = pgTable(
  "llm_providers",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    preset: text("preset").notNull(), // openrouter | anthropic | openai | gemini | agnes | deepseek | glm | custom
    name: text("name").notNull(),
    baseUrl: text("base_url").notNull(),
    apiStyle: text("api_style").notNull().default("openai"), // openai | anthropic
    encryptedApiKey: text("encrypted_api_key"),
    defaultModel: text("default_model").notNull().default(""),
    fallbackModel: text("fallback_model").notNull().default(""),
    allowPrivateNetwork: boolean("allow_private_network").notNull().default(false),
    timeoutMs: integer("timeout_ms").notNull().default(30_000),
    dailyTokenLimit: integer("daily_token_limit").notNull().default(500_000),
    dailySpendLimitUsd: text("daily_spend_limit_usd").notNull().default("25.00"),
    isDefault: boolean("is_default").notNull().default(false),
    isEnabled: boolean("is_enabled").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("llm_providers_preset_name_idx").on(table.preset, table.name)]
);

export const llmFeatureRoutes = pgTable(
  "llm_feature_routes",
  {
    featureKey: text("feature_key").primaryKey(), // next_steps | summary | notification_draft | ioc_mitre | gap_analysis | chat
    providerId: uuid("provider_id").references(() => llmProviders.id, { onDelete: "set null" }),
    modelOverride: text("model_override").notNull().default(""),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  }
);

export const aiInteractionLogs = pgTable(
  "ai_interaction_logs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id),
    providerId: uuid("provider_id").references(() => llmProviders.id, { onDelete: "set null" }),
    featureKey: text("feature_key").notNull(),
    model: text("model").notNull(),
    promptSha256: text("prompt_sha256").notNull(),
    citedRecordIds: jsonb("cited_record_ids").$type<string[]>().notNull().default([]),
    responseText: text("response_text").notNull(),
    tokensIn: integer("tokens_in").notNull().default(0),
    tokensOut: integer("tokens_out").notNull().default(0),
    acceptedByUser: boolean("accepted_by_user").notNull().default(false),
    acceptedAt: timestamp("accepted_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("ai_logs_incident_idx").on(table.incidentId)]
);

// --- Phase 6: PDF Reports & Post-Incident Reviews ---

export const reports = pgTable(
  "reports",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    reportType: text("report_type").notNull(), // executive_summary | full_technical | chain_of_custody | regulator_notification | post_incident_review
    version: integer("version").notNull().default(1),
    isRedacted: boolean("is_redacted").notNull().default(false),
    status: text("status").notNull().default("draft"), // draft | approved
    sha256: text("sha256").notNull(),
    objectKey: text("object_key"),
    objectVersionId: text("object_version_id"),
    draftReportId: uuid("draft_report_id"),
    snapshotJson: jsonb("snapshot_json").$type<Record<string, unknown>>(),
    generatedBy: uuid("generated_by")
      .notNull()
      .references(() => users.id),
    approvedBy: uuid("approved_by").references(() => users.id),
    approvedAt: timestamp("approved_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("reports_incident_idx").on(table.incidentId)]
);

export const postIncidentReviews = pgTable(
  "post_incident_reviews",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "restrict" }),
    rootCause: text("root_cause").notNull().default(""),
    lessonsLearned: text("lessons_learned").notNull().default(""),
    recommendations: text("recommendations").notNull().default(""),
    correctiveActionsJson: jsonb("corrective_actions_json")
      .$type<Array<{ id: string; title: string; owner: string; dueDate: string; status: string }>>()
      .notNull()
      .default([]),
    updatedBy: uuid("updated_by").references(() => users.id),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("pir_incident_unique_idx").on(table.incidentId)]
);
