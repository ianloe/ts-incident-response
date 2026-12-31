ALTER TABLE "affected_assets" DROP CONSTRAINT "affected_assets_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "ai_interaction_logs" DROP CONSTRAINT "ai_interaction_logs_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "chat_messages" DROP CONSTRAINT "chat_messages_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "decisions" DROP CONSTRAINT "decisions_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "incident_memberships" DROP CONSTRAINT "incident_memberships_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "incident_timestamp_corrections" DROP CONSTRAINT "incident_timestamp_corrections_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "iocs" DROP CONSTRAINT "iocs_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "member_role_approvals" DROP CONSTRAINT "member_role_approvals_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "playbook_runs" DROP CONSTRAINT "playbook_runs_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "post_incident_reviews" DROP CONSTRAINT "post_incident_reviews_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "regulatory_clocks" DROP CONSTRAINT "regulatory_clocks_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "reports" DROP CONSTRAINT "reports_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "tasks" DROP CONSTRAINT "tasks_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "timeline_entries" DROP CONSTRAINT "timeline_entries_incident_id_incidents_id_fk";
--> statement-breakpoint
ALTER TABLE "evidence_derived_objects" ADD COLUMN "object_version_id" text;--> statement-breakpoint
ALTER TABLE "affected_assets" ADD CONSTRAINT "affected_assets_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_interaction_logs" ADD CONSTRAINT "ai_interaction_logs_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "chat_messages" ADD CONSTRAINT "chat_messages_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "decisions" ADD CONSTRAINT "decisions_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "incident_memberships" ADD CONSTRAINT "incident_memberships_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "incident_timestamp_corrections" ADD CONSTRAINT "incident_timestamp_corrections_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "iocs" ADD CONSTRAINT "iocs_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "member_role_approvals" ADD CONSTRAINT "member_role_approvals_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "playbook_runs" ADD CONSTRAINT "playbook_runs_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "post_incident_reviews" ADD CONSTRAINT "post_incident_reviews_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "regulatory_clocks" ADD CONSTRAINT "regulatory_clocks_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "reports" ADD CONSTRAINT "reports_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "tasks" ADD CONSTRAINT "tasks_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "timeline_entries" ADD CONSTRAINT "timeline_entries_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE restrict ON UPDATE no action;