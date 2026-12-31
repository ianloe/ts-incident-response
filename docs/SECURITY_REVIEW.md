# IR Command Security Review

This document records the security controls implemented on branch `security-fixes` and maps each numbered remediation item to its verification test suite.

## Remediation Status Matrix

| Item | Summary | Status | Backing Test |
| :--- | :--- | :--- | :--- |
| 1 | Custody transfer request, expiry, per-action re-authentication, and versioned transaction | Fixed | `src/lib/__tests__/item1-custody-transfer.test.ts` |
| 2 | Report generation (`POST`, `report:generate`) separated from approval (`report:approve`, non-self-approval, Object Lock PDF) | Fixed | `src/lib/__tests__/item2-reports.test.ts` |
| 3 | Mandatory `SEED_ADMIN_PASSWORD` (>= 14 chars), `mustChangePassword` gate, password change/reset, and account disable/enable | Fixed | `src/lib/__tests__/item3-admin-password.test.ts` |
| 4 | Advisory-locked gapless `chain_seq`, unique `prev_hash` index, canonical JSON, and epoch script | Fixed | `src/lib/__tests__/item4-audit-concurrency.test.ts` |
| 5 | PostgreSQL-backed rate limiting, `TRUSTED_PROXY_COUNT` IP extraction, constant-time login, and WebAuthn non-enumeration | Fixed | `src/lib/__tests__/item5-rate-limit.test.ts` |
| 6 | Mandatory MFA gate, pending TOTP secret rotation, TOTP replay rejection, recovery codes, and `userVerification: required` | Partly fixed | `src/lib/__tests__/item6-mfa.test.ts` |
| 7 | Granular RBAC capabilities, `TLP:RED`/`TLP:AMBER+STRICT` external filtering, POST evidence download, IC-only AI toggle, and `previewHash` | Fixed | `src/lib/__tests__/item7-rbac-ai.test.ts` |
| 8 | Self-role-change block, last incident commander protection, and two-person approval for admin evidence-role grants | Partly fixed | `src/lib/__tests__/item8-members.test.ts` |
| 9 | Cross-incident AI interaction acceptance filtered by both `id` and `incidentId` | Fixed | `src/lib/__tests__/item9-ai-cross-incident.test.ts` |
| 10 | Versioned HMAC-SHA-256 audit hashing (`hash_version = 2`), Object Lock checkpoints, and checkpoint verification | Fixed | `src/lib/__tests__/item10-audit-checkpoints.test.ts` |
| 11 | DB `DELETE`/`TRUNCATE` revocations, column-level `UPDATE` on `evidence_items`, `ON DELETE RESTRICT`, versioned S3 reads, and derived/custody/audit hash checks | Fixed | `src/lib/__tests__/item11-evidence-hardening.test.ts`, `src/lib/__tests__/db-integration.test.ts` |
| 12 | Service worker `/api/` `NetworkOnly`, `apis` cache deletion, `Cache-Control: no-store`, and non-extractable IndexedDB `CryptoKey` | Partly fixed | `src/lib/__tests__/item12-device-cache.test.ts`, `tests/e2e/item12-cache-storage.spec.ts` |
| 13 | Ed25519 signing of export manifest and custody ledger, admin public key display, and strict `verify-bundle.py` | Partly fixed | `src/lib/__tests__/item13-export-bundle.test.ts` |
| 14 | ClamAV in Compose, quarantine (`423`) on unscanned downloads, `413` size limits, stream hashing, derived scan, and 1 to 3650 day retention | Fixed | `src/lib/__tests__/item14-uploads.test.ts` |
| 15 | AI redaction preserving ISO dates, times, UUIDs, and record IDs; key/value secrets and configurable IPs; per-request random delimiters | Fixed | `src/lib/__tests__/item15-redaction-delimiters.test.ts` |
| 16 | SSRF single-resolution pinned fetch, redirect refusal, HTTPS enforcement, API key re-entry on URL/provider change, daily token/spend limits, and route audit | Fixed | `src/lib/__tests__/item16-llm-ssrf.test.ts` |
| 17 | RFC 4180 CSV formula escaping, nonce CSP without `unsafe-inline` scripts, HSTS, redacted `/api/health`, localhost-bound Compose, placeholder `.env.example`, and `arctic` removal | Fixed | `src/lib/__tests__/item17-web-deploy.test.ts` |
| 18 | Fixed `Dockerfile` `COPY`, `migrate` and `app` Compose services, offline file queue, admin notification channels, OIDC claim removal | Partly fixed | `src/lib/__tests__/item18-product-claims.test.ts` |

## Open Items

- **Item 6 (UI)**: Enrolment gate (`ForceMfaEnrolment`) and API routes for passkeys and recovery codes are implemented and tested; a dedicated passkey/recovery-code management screen inside `IncidentWorkspace` settings remains open.
- **Item 8 (UI)**: Two-person approval for administrator evidence-role grants is enforced on `/api/incidents/[id]/members`, without a dedicated pending-approvals UI list yet.
- **Item 12 (Playwright execution)**: `tests/e2e/item12-cache-storage.spec.ts` is written; browser execution against a running Next.js server with Playwright Chromium is pending in this environment.
- **Item 13 (`verify-bundle.py` in Alpine)**: Ed25519 signature generation and key fingerprint checks passed in Vitest; running the generated `verify-bundle.py` subprocess requires `python3` and `openssl` (skipped inside `node:24-alpine`).
- **Item 18 (`docker compose up` from a clean clone)**: `Dockerfile` and `docker-compose.yml` are updated and verified against tests; a full clean-clone `docker compose up` smoke run should be executed on the target host with production `.env` values populated.
