<p align="center">
  <img src="public/images/tactics-solutions-ir-logo.png" alt="Tactics Solutions Incident Response" width="480" />
</p>

# IR Command

**Out-of-band Progressive Web App for live security incident response and digital evidence custody.**

Credit: **Ian Loe**, Tactics Solutions.

---

## Overview

IR Command is built for security teams managing a live incident when responders are tired, under time pressure, or working from a mobile device, and when corporate identity providers and networks may be compromised. It runs **out of band** with local authentication, immutable Write Once Read Many (WORM) evidence storage, and a tamper-evident hash-chained audit log.

## Key Features & Functions

### 1. Out-of-Band Access, Roles & Team Collaboration
- **Local-First Authentication**: Argon2id password authentication with mandatory MFA (WebAuthn Passkeys, TOTP, and one-time recovery codes).
- **Per-Incident Access Control**: Nine distinct roles (`Administrator`, `Incident Commander`, `Responder`, `Evidence Custodian`, `Scribe`, `Legal/Privacy`, `Communications`, `Executive`, and time-limited `External Party`) enforced server-side on every request.
- **Restricted Incidents**: Sensitive cases (such as insider investigations) are invisible (`404`) to anyone not explicitly assigned, including unassigned administrators.
- **Real-Time Collaboration**: Server-Sent Events (SSE) updates, incident chat with `@mentions`, shift handover notes, tasks with due times, decision log, TLP 2.0 markings, and optimistic concurrency checks that prevent silent overwrites.

### 2. Guided Playbooks & Best-Practice Frameworks
- **Versioned Playbook Engine**: Incidents pin the playbook version they started with. Administrators can publish new versions without altering active investigations.
- **12 Starter Playbooks**: Ransomware, Business Email Compromise, Phishing, Personal Data Breach, Credential or Identity Compromise, Cloud Account Compromise, Insider Threat, DDoS, Web Application Compromise, Lost or Stolen Device, Supplier Compromise, and AI System Incident.
- **RFC 3227 Volatility & Branching**: Plain-language guidance, "why this matters" notes, required fields, decision branches, mandatory skip reasons, and warnings before destructive actions such as rebooting or reimaging.
- **Selectable Frameworks**: NIST SP 800-61 Rev. 3 (CSF 2.0), SANS PICERL, ISO/IEC 27035, CISA Playbooks, and Custom, mapped to a canonical taxonomy so frameworks can be switched mid-incident without losing data.

### 3. Digital Evidence & Chain of Custody
- **Dual SHA-256 Verification**: SHA-256 is computed in the browser at capture and recomputed on the server; mismatches are rejected immediately.
- **Immutable Object Lock Storage**: Originals are locked in RustFS S3 Object Lock (`COMPLIANCE` mode) while previews, redactions, and annotations are stored as separate derived objects.
- **Malware Quarantine & Safe Downloads**: Uploads are streamed to ClamAV (`clamd`) when configured and served only as sandboxed attachments (`Content-Disposition: attachment`, `nosniff`).
- **Custody Ledger & Integrity Verification**: Append-only custody events (`collect`, `view`, `download`, `transfer`, `analyse`, `export`, `release`), recipient re-authentication on custody transfers, printable QR labels for physical items, legal hold, two-person disposal approval, and one-click "Verify integrity" checks across RustFS and the hash-chained `audit_log`.
- **ISO/IEC 27037 Alignment**: Evidence workflows align with ISO/IEC 27037 principles; the tool supports, but does not by itself guarantee, legal admissibility.

### 4. Dashboard, Timers & Regulatory Clocks
- **Synchronised Incident Timers**: Server-synchronised elapsed timers and separated lifecycle timestamps (occurred, detected, reported, declared, contained, eradicated, recovered, closed) with audited correction reasons.
- **Regulatory Countdown Clocks**: Editable templates with amber and red thresholds, owners, and submission evidence for Singapore PDPA (3 calendar days), Singapore Cybersecurity Act CII (2 hours), MAS TRM (1 hour initial, 14 days root cause), and GDPR (72 hours).
- **Operations Metrics & War Room**: MTTD, MTTA, MTTC, MTTR, severity/phase breakdowns, and a large-screen War Room view (`/war-room`), excluding Exercise Mode drills.
- **Notifications & SIEM Integration**: SSRF-protected outbound webhooks (Slack, Microsoft Teams, email relay, HMAC-signed webhooks) and an HMAC-authenticated, replay-protected inbound SIEM/EDR webhook.

### 5. Advisory AI Assistance & LLM Admin Panel
- **Advisory Only**: AI suggests next steps, drafts handover/executive summaries and notifications, extracts IOCs/MITRE ATT&CK candidates, and identifies timeline gaps. It has no tools with side effects and requires human acceptance before anything enters the record.
- **Prompt-Injection & Privacy Defence**: Redacts passwords, key/value secrets, cloud keys, tokens, NRIC, email, phone, and configurable IP addresses while preserving ISO dates, times, UUIDs, and record IDs; requires preview hash verification before execution (`previewHash`); wraps untrusted incident data in random per-request delimiters; enforces daily token and spend limits; and cannot disable redaction on restricted incidents.
- **8 LLM Provider Presets**: OpenRouter, Anthropic, OpenAI, Google Gemini, Agnes AI, DeepSeek, GLM (Z.ai), and Custom (Ollama/vLLM with explicit SSRF private-network allowlisting), with encrypted write-only API keys.

### 6. A4 PDF Reports & Offline-Verifiable Export Bundle
- **A4 PDF Reports**: Executive Summary, Full Technical Report, Chain of Custody Certificate, Regulator Notification Draft, and Post-Incident Review with embedded fonts, Table of Contents, page numbers, TLP markings, `DRAFT` watermark until approved, redacted variant, and PDF SHA-256 recorded in the audit log.
- **Evidence Export Bundle**: ZIP archive containing original evidence files, SHA-256 manifest, custody ledger, Ed25519 signatures (`manifest.sig`, `custody-ledger.sig`), signing public key (`public-key.pem`) with administrator-verifiable SHA-256 fingerprint, and standalone offline verification scripts (`verify-bundle.sh` and `verify-bundle.py`) that fail on missing or extra files.

### 7. Offline PWA & Security Hardening
- **Encrypted Offline Queue**: Service worker (`Serwist`) with `/api/` configured as `NetworkOnly`, `Cache-Control: no-store` on API responses, and AES-GCM encrypted IndexedDB storage backed by a non-extractable `CryptoKey` preserving original capture timestamps, SHA-256 hashes, and offline evidence files, with automatic cache wipe on logout, expiry, and remote session revocation.

## Security Architecture & Controls

IR Command is hardened end-to-end across authentication, authorisation, evidence integrity, AI safety, and deployment:

- **Authentication & Rate Limiting**: Mandatory MFA (TOTP, WebAuthn with `userVerification: required`, and one-time recovery codes), `mustChangePassword` enforcement for seeded or reset accounts, PostgreSQL-backed per-IP and per-account rate limiting with growing lockouts, constant-time login responses, and single-use WebAuthn challenges.
- **Server-Side RBAC & TLP Enforcement**: Capability-based authorisation across all routes, `TLP:RED` and `TLP:AMBER+STRICT` isolation from `External Party` users, incident-commander-only AI enablement, last-commander and self-role-change protections, and two-person approval when administrators grant evidence roles.
- **Custody & Report Separation**: Expiring `custody_transfer_requests` with per-action recipient re-authentication and versioned transactions; report generation (`report:generate`) separated from non-self approval (`report:approve`) over Object Lock PDFs.
- **Tamper-Evident Audit & Database Least Privilege**: Advisory-locked gapless `chain_seq` with versioned HMAC-SHA-256 entry hashing (`hash_version = 2`), automatic S3 Object Lock checkpoints every 100 entries or 5 minutes, database `DELETE`/`TRUNCATE` revocations and column-level `UPDATE` restrictions for `ir_app`, `ON DELETE RESTRICT` on protected tables, and version-pinned S3 integrity verification across primary and derived objects.
- **Upload Quarantine, SSRF & Web Hardening**: Pre-body `Content-Length` limits, streaming SHA-256 hashing, ClamAV scanning with `423` download quarantine when unavailable, `1..3650` day retention bounds, single-resolution pinned outbound `fetch` refusing redirects and private/reserved IPs, RFC 4180 CSV formula escaping, nonce-based CSP without `unsafe-inline` scripts, HSTS, and localhost-bound Docker Compose services with mandatory secrets.

---

## Documentation

- [User Manual](docs/USER_MANUAL.md)
- [Responder Quick Start](docs/RESPONDER_QUICK_START.md)
- [Administrator Guide](docs/ADMIN_GUIDE.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [Backup and Restore](docs/BACKUP_AND_RESTORE.md)
- [Security Review & Test Matrix](docs/SECURITY_REVIEW.md)
- [Upgrade Guide](docs/UPGRADE.md)

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` and set strong random secrets for `POSTGRES_PASSWORD`, `IR_APP_DB_PASSWORD`, `ENCRYPTION_KEY`, `AUDIT_SIGNING_SECRET`, `EXPORT_SIGNING_SECRET`, `S3_ACCESS_KEY`, and `S3_SECRET_KEY`.
2. Start all services (PostgreSQL 19, RustFS, ClamAV, database migrations, and the application):
   ```sh
   docker compose up -d
   ```
3. Install dependencies, run migrations, and seed default frameworks, playbooks, regulatory templates, and the initial administrator (`admin@ir-command.local`):
   ```sh
   npm ci
   npm run db:migrate
   npm run db:seed
   ```
4. Run tests and start the application:
   ```sh
   npm run typecheck
   npm test
   npm run dev
   ```
