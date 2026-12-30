import { describe, expect, it } from "vitest";
import { redactSensitiveText, sanitiseAiOutputText } from "../ai-redact";
import { LLM_PRESETS, SYSTEM_ADVISORY_PROMPT } from "../llm-client";

describe("Phase 5 AI Safety, Redaction & Presets", () => {
  it("redacts secrets, API keys, NRIC, and emails before sending to LLM", () => {
    const raw =
      "User S1234567A (alice@corp.local) leaked sk-1234567890abcdef123456 and Bearer mySecretJwtToken123";
    const redacted = redactSensitiveText(raw);
    expect(redacted).not.toContain("S1234567A");
    expect(redacted).not.toContain("alice@corp.local");
    expect(redacted).not.toContain("sk-1234567890abcdef123456");
    expect(redacted).not.toContain("mySecretJwtToken123");
    expect(redacted).toContain("[REDACTED_NRIC]");
    expect(redacted).toContain("[REDACTED_EMAIL]");
    expect(redacted).toContain("[REDACTED_API_KEY]");
  });

  it("strips HTML tags from AI output so raw HTML cannot execute", () => {
    const unsafe = 'Summary <script>alert(1)</script><img src="https://evil.test/x.png">';
    const safe = sanitiseAiOutputText(unsafe);
    expect(safe).not.toContain("<script>");
    expect(safe).not.toContain("<img");
  });

  it("includes all 8 verified LLM presets and prompt-injection data framing", () => {
    expect(LLM_PRESETS).toHaveLength(8);
    expect(LLM_PRESETS.find((p) => p.preset === "agnes")?.defaultBaseUrl).toBe(
      "https://apihub.agnes-ai.com/v1"
    );
    expect(LLM_PRESETS.find((p) => p.preset === "glm")?.defaultBaseUrl).toBe(
      "https://api.z.ai/api/paas/v4"
    );
    expect(SYSTEM_ADVISORY_PROMPT).toContain("<UNTRUSTED_INCIDENT_DATA>");
  });
});
