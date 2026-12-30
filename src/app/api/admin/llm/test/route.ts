import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { llmProviders } from "@/db/schema";
import { eq } from "drizzle-orm";
import { getCurrentUser, verifyCsrfOrigin } from "@/lib/auth";
import { decryptSecret } from "@/lib/crypto";
import { fetchProviderModels } from "@/lib/llm-client";

const testSchema = z.object({
  providerId: z.string().uuid(),
});

export async function POST(req: Request) {
  if (!(await verifyCsrfOrigin())) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }

  const user = await getCurrentUser();
  if (!user || user.orgRole !== "administrator") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = testSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "providerId required" }, { status: 400 });
  }

  const [provider] = await db
    .select()
    .from(llmProviders)
    .where(eq(llmProviders.id, parsed.data.providerId))
    .limit(1);

  if (!provider) {
    return NextResponse.json({ error: "Provider not found" }, { status: 404 });
  }

  const apiKey = provider.encryptedApiKey
    ? decryptSecret(provider.encryptedApiKey)
    : null;

  const result = await fetchProviderModels({
    baseUrl: provider.baseUrl,
    apiStyle: provider.apiStyle === "anthropic" ? "anthropic" : "openai",
    apiKey,
    allowPrivateNetwork: provider.allowPrivateNetwork,
    timeoutMs: provider.timeoutMs,
  });

  if (!result.ok) {
    return NextResponse.json({ ok: false, error: result.error }, { status: 502 });
  }

  return NextResponse.json({
    ok: true,
    models: result.models,
    modelCount: result.models.length,
  });
}
