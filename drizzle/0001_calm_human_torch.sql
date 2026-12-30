CREATE TYPE "public"."custody_action" AS ENUM('collect', 'view', 'download', 'transfer_requested', 'transfer_accepted', 'analyse', 'export', 'release');--> statement-breakpoint
CREATE TYPE "public"."disposal_status" AS ENUM('pending', 'approved_one', 'approved_two', 'executed', 'rejected');--> statement-breakpoint
CREATE TYPE "public"."evidence_type" AS ENUM('digital', 'physical');--> statement-breakpoint
CREATE TYPE "public"."scan_status" AS ENUM('pending', 'clean', 'infected', 'scan_unavailable');--> statement-breakpoint
CREATE TABLE "custody_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"evidence_id" uuid NOT NULL,
	"action" "custody_action" NOT NULL,
	"actor_id" uuid NOT NULL,
	"recipient_id" uuid,
	"recipient_reauth_at" timestamp with time zone,
	"purpose" text NOT NULL,
	"sha256_at_event" text,
	"occurred_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "evidence_derived_objects" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"parent_evidence_id" uuid NOT NULL,
	"kind" text NOT NULL,
	"description" text DEFAULT '' NOT NULL,
	"object_key" text NOT NULL,
	"mime_type" text NOT NULL,
	"byte_size" bigint NOT NULL,
	"sha256" text NOT NULL,
	"created_by" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "evidence_disposal_requests" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"evidence_id" uuid NOT NULL,
	"requested_by" uuid NOT NULL,
	"reason" text NOT NULL,
	"approver_1_id" uuid,
	"approver_1_at" timestamp with time zone,
	"approver_2_id" uuid,
	"approver_2_at" timestamp with time zone,
	"status" "disposal_status" DEFAULT 'pending' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "evidence_items" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"incident_id" uuid NOT NULL,
	"tag_number" text NOT NULL,
	"type" "evidence_type" DEFAULT 'digital' NOT NULL,
	"tlp_level" "tlp_level" DEFAULT 'TLP:AMBER' NOT NULL,
	"title" text NOT NULL,
	"what" text NOT NULL,
	"source_system" text NOT NULL,
	"collected_by" uuid NOT NULL,
	"current_custodian_id" uuid NOT NULL,
	"collected_at_client" timestamp with time zone NOT NULL,
	"collected_at_server" timestamp with time zone DEFAULT now() NOT NULL,
	"clock_drift_ms" integer DEFAULT 0 NOT NULL,
	"clock_drift_flagged" boolean DEFAULT false NOT NULL,
	"client_timezone" text DEFAULT 'Asia/Singapore' NOT NULL,
	"where_location" text NOT NULL,
	"how_collected" text NOT NULL,
	"tool_used" text NOT NULL,
	"original_filename" text,
	"mime_type" text,
	"byte_size" bigint DEFAULT 0 NOT NULL,
	"sha256_client" text,
	"sha256_server" text,
	"object_key" text,
	"object_version_id" text,
	"lock_mode" text DEFAULT 'COMPLIANCE',
	"retain_until" timestamp with time zone,
	"legal_hold" boolean DEFAULT false NOT NULL,
	"scan_status" "scan_status" DEFAULT 'pending' NOT NULL,
	"metadata_json" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"is_offline_queued" boolean DEFAULT false NOT NULL,
	"client_mutation_id" text,
	"version" integer DEFAULT 1 NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "custody_events" ADD CONSTRAINT "custody_events_evidence_id_evidence_items_id_fk" FOREIGN KEY ("evidence_id") REFERENCES "public"."evidence_items"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "custody_events" ADD CONSTRAINT "custody_events_actor_id_users_id_fk" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "custody_events" ADD CONSTRAINT "custody_events_recipient_id_users_id_fk" FOREIGN KEY ("recipient_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_derived_objects" ADD CONSTRAINT "evidence_derived_objects_parent_evidence_id_evidence_items_id_fk" FOREIGN KEY ("parent_evidence_id") REFERENCES "public"."evidence_items"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_derived_objects" ADD CONSTRAINT "evidence_derived_objects_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_disposal_requests" ADD CONSTRAINT "evidence_disposal_requests_evidence_id_evidence_items_id_fk" FOREIGN KEY ("evidence_id") REFERENCES "public"."evidence_items"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_disposal_requests" ADD CONSTRAINT "evidence_disposal_requests_requested_by_users_id_fk" FOREIGN KEY ("requested_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_disposal_requests" ADD CONSTRAINT "evidence_disposal_requests_approver_1_id_users_id_fk" FOREIGN KEY ("approver_1_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_disposal_requests" ADD CONSTRAINT "evidence_disposal_requests_approver_2_id_users_id_fk" FOREIGN KEY ("approver_2_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_items" ADD CONSTRAINT "evidence_items_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_items" ADD CONSTRAINT "evidence_items_collected_by_users_id_fk" FOREIGN KEY ("collected_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "evidence_items" ADD CONSTRAINT "evidence_items_current_custodian_id_users_id_fk" FOREIGN KEY ("current_custodian_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "custody_evidence_idx" ON "custody_events" USING btree ("evidence_id");--> statement-breakpoint
CREATE INDEX "derived_parent_idx" ON "evidence_derived_objects" USING btree ("parent_evidence_id");--> statement-breakpoint
CREATE INDEX "disposal_evidence_idx" ON "evidence_disposal_requests" USING btree ("evidence_id");--> statement-breakpoint
CREATE UNIQUE INDEX "evidence_tag_number_idx" ON "evidence_items" USING btree ("tag_number");--> statement-breakpoint
CREATE INDEX "evidence_incident_idx" ON "evidence_items" USING btree ("incident_id");