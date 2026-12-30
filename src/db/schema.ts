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
  encryptedSecret: text("encrypted_secret").notNull(),
  verifiedAt: timestamp("verified_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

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
      .references(() => incidents.id, { onDelete: "cascade" }),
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
      .references(() => incidents.id, { onDelete: "cascade" }),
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

// --- Append-only Hash-Chained Audit Log ---

export const auditLog = pgTable(
  "audit_log",
  {
    seq: bigserial("seq", { mode: "number" }).primaryKey(),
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
