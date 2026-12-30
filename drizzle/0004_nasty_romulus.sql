CREATE TABLE "ai_interaction_logs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"incident_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"provider_id" uuid,
	"feature_key" text NOT NULL,
	"model" text NOT NULL,
	"prompt_sha256" text NOT NULL,
	"cited_record_ids" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"response_text" text NOT NULL,
	"tokens_in" integer DEFAULT 0 NOT NULL,
	"tokens_out" integer DEFAULT 0 NOT NULL,
	"accepted_by_user" boolean DEFAULT false NOT NULL,
	"accepted_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "llm_feature_routes" (
	"feature_key" text PRIMARY KEY NOT NULL,
	"provider_id" uuid,
	"model_override" text DEFAULT '' NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "llm_providers" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"preset" text NOT NULL,
	"name" text NOT NULL,
	"base_url" text NOT NULL,
	"api_style" text DEFAULT 'openai' NOT NULL,
	"encrypted_api_key" text,
	"default_model" text DEFAULT '' NOT NULL,
	"fallback_model" text DEFAULT '' NOT NULL,
	"allow_private_network" boolean DEFAULT false NOT NULL,
	"timeout_ms" integer DEFAULT 30000 NOT NULL,
	"daily_token_limit" integer DEFAULT 500000 NOT NULL,
	"daily_spend_limit_usd" text DEFAULT '25.00' NOT NULL,
	"is_default" boolean DEFAULT false NOT NULL,
	"is_enabled" boolean DEFAULT true NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "ai_interaction_logs" ADD CONSTRAINT "ai_interaction_logs_incident_id_incidents_id_fk" FOREIGN KEY ("incident_id") REFERENCES "public"."incidents"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_interaction_logs" ADD CONSTRAINT "ai_interaction_logs_user_id_users_id_fk" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "ai_interaction_logs" ADD CONSTRAINT "ai_interaction_logs_provider_id_llm_providers_id_fk" FOREIGN KEY ("provider_id") REFERENCES "public"."llm_providers"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "llm_feature_routes" ADD CONSTRAINT "llm_feature_routes_provider_id_llm_providers_id_fk" FOREIGN KEY ("provider_id") REFERENCES "public"."llm_providers"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "ai_logs_incident_idx" ON "ai_interaction_logs" USING btree ("incident_id");--> statement-breakpoint
CREATE UNIQUE INDEX "llm_providers_preset_name_idx" ON "llm_providers" USING btree ("preset","name");