# Security Review (OWASP ASVS Level 2 Alignment)

- **Authentication & Session Management**: Argon2id password hashing, WebAuthn Passkeys (`@simplewebauthn/server`), TOTP MFA (`otplib`), opaque SHA-256-hashed HTTP-only `SameSite=Lax` sessions, rate limiting, and remote session revocation with automatic client cache wipe.
- **Access Control**: Server-side per-incident RBAC enforced on every endpoint (`getIncidentAccess` / `requireIncidentCapability`). Restricted incidents return `404` to unassigned users.
- **Audit & Evidence Integrity**: `ir_app` PostgreSQL role has `INSERT` and `SELECT` only on `audit_log` and `custody_events`; rows are SHA-256 hash-chained with signed checkpoints published to RustFS Object Lock.
- **Hostile Upload & XSS Defence**: ClamAV `clamd` `INSTREAM` scanning, UUID object keys, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox` on downloads.
- **SSRF & AI Safety**: DNS resolution + private/loopback/metadata IP blocking (`src/lib/ssrf.ts`), PII/secret redaction before LLM calls, `<UNTRUSTED_INCIDENT_DATA>` prompt-injection framing, zero side-effect LLM tools, and plain-text output rendering.
