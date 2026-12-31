ALTER TABLE "reports" ADD COLUMN "object_key" text;--> statement-breakpoint
ALTER TABLE "reports" ADD COLUMN "object_version_id" text;--> statement-breakpoint
ALTER TABLE "reports" ADD COLUMN "draft_report_id" uuid;--> statement-breakpoint
ALTER TABLE "reports" ADD COLUMN "snapshot_json" jsonb;