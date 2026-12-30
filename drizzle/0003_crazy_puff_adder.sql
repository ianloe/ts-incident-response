CREATE TABLE "inbound_webhook_events" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"delivery_id" text NOT NULL,
	"source_system" text NOT NULL,
	"incident_id" uuid,
	"received_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "notification_channels" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"kind" text NOT NULL,
	"endpoint_url" text NOT NULL,
	"encrypted_secret" text,
	"allow_private_network" boolean DEFAULT false NOT NULL,
	"is_enabled" boolean DEFAULT true NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "notifications_log" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"incident_id" uuid,
	"channel_id" uuid,
	"event_type" text NOT NULL,
	"status" text NOT NULL,
	"detail" text DEFAULT '' NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "regulatory_clocks" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"incident_id" uuid NOT NULL,
	"template_id" uuid,
	"title" text NOT NULL,
	"trigger_event" text NOT NULL,
	"started_at" timestamp with time zone NOT NULL,
	"deadline_at" timestamp with time zone NOT NULL,
	"amber_at" timestamp with time zone NOT NULL,
	"red_at" timestamp with time zone NOT NULL,
	"owner_id" uuid,
	"submitted_at" timestamp with time zone,
	"submission_reference" text,
	"submission_evidence_id" uuid,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "regulatory_templates" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"code" text NOT NULL,
	"name" text NOT NULL,
	"jurisdiction" text NOT NULL,
	"trigger_description" text NOT NULL,
	"deadline_hours" integer NOT NULL,
	"amber_threshold_pct" integer DEFAULT 50 NOT NULL,
	"red_threshold_pct" integer DEFAULT 80 NOT NULL,
	"source_url" text NOT NULL,
	"last_verified_date" text NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "inbound_webhook_events" ADD CONSTRAINT "inbound_webhook_events_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications_log" ADD CONSTRAINT "notifications_log_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "notifications_log" ADD CONSTRAINT "notifications_log_channel_id_notification_channels_id_fk" FOREIGN KEY ("channel_id") REFERENCES "public"."notification_channels"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "regulatory_clocks" ADD CONSTRAINT "regulatory_clocks_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "regulatory_clocks" ADD CONSTRAINT "regulatory_clocks_template_id_regulatory_templates_id_fk" FOREIGN KEY ("template_id") REFERENCES "public"."regulatory_templates"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "regulatory_clocks" ADD CONSTRAINT "regulatory_clocks_owner_id_users_id_fk" FOREIGN KEY ("owner_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "regulatory_clocks" ADD CONSTRAINT "regulatory_clocks_submission_evidence_id_evidence_items_id_fk" FOREIGN KEY ("submission_evidence_id") REFERENCES "public"."evidence_items"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "inbound_webhook_delivery_idx" ON "inbound_webhook_events" USING btree ("delivery_id");--> statement-breakpoint
CREATE INDEX "notif_log_incident_idx" ON "notifications_log" USING btree ("incident_id");--> statement-breakpoint
CREATE INDEX "reg_clocks_incident_idx" ON "regulatory_clocks" USING btree ("incident_id");--> statement-breakpoint
CREATE UNIQUE INDEX "reg_templates_code_idx" ON "regulatory_templates" USING btree ("code");