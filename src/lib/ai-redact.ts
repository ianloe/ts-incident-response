/**
 * Redacts secrets and personal data by default before sending incident context to an LLM.
 */
export function redactSensitiveText(input: string): string {
  let out = input;
  // PEM private keys
  out = out.replace(
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    "[REDACTED_PRIVATE_KEY]"
  );
  // Bearer tokens & JWTs
  out = out.replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED_TOKEN]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]");
  // Common API keys (OpenAI, Anthropic, GitHub, Google, AWS)
  out = out.replace(/\b(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g, "[REDACTED_API_KEY]");
  // Singapore NRIC / FIN
  out = out.replace(/\b[STFGM]\d{7}[A-Z]\b/gi, "[REDACTED_NRIC]");
  // Email addresses
  out = out.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, "[REDACTED_EMAIL]");
  // Phone numbers (8+ digits with optional +/spaces/hyphens)
  out = out.replace(/(?<!\d)(\+?\d[\d\s-]{7,15}\d)(?!\d)/g, "[REDACTED_PHONE]");
  return out;
}

/**
 * Strips any raw HTML tags from LLM output so it is never rendered as active HTML.
 */
export function sanitiseAiOutputText(raw: string): string {
  return raw.replace(/<[^>]*>/g, "");
}
