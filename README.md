<p align="center">
  <img src="public/images/tactics-solutions-ir-logo.png" alt="Tactics Solutions Incident Response" width="480" />
</p>

# IR Command

**Out-of-band Progressive Web App for live security incident response and digital evidence custody.**

Credit: **Ian Loe**, Tactics Solutions.

---

## Overview

IR Command is designed to be operated during a live security incident, when teams are tired, rushed, or working from a mobile device, and when corporate identity and networks may be compromised. It runs **out of band** with local authentication, immutable WORM evidence storage, and a hash-chained audit log.

## Stack

- **Frontend & Server**: Next.js 16.5.3 (App Router), React 19.3.1, TypeScript (strict mode), Tailwind CSS 4.3.5
- **Database**: PostgreSQL 19 with Drizzle ORM (`drizzle-orm` 0.45.4) and privilege-separated runtime role (`ir_app` has `INSERT` and `SELECT` only on `audit_log`)
- **Object Storage**: RustFS (S3-compatible WORM storage with Object Lock)
- **Authentication**: Local Argon2id passwords, WebAuthn Passkeys (`@simplewebauthn/server` 14.2.1), TOTP MFA (`otplib` 13.6.0), and optional OIDC SSO
- **PWA**: Serwist (`@serwist/next` 9.6.0)

## Delivery Phases

1. **Phase 1 (Complete)**: Foundations (out-of-band authentication, per-incident RBAC, restricted incident isolation, optimistic concurrency, append-only hash-chained audit log)
2. **Phase 2 (In Progress)**: Evidence capture, SHA-256 verification, RustFS Object Lock, ClamAV scanning, custody ledger, legal hold, two-person disposal, and integrity verification
3. **Phase 3**: Playbook engine, frameworks, unified timeline, tasks, and collaboration
4. **Phase 4**: Dashboard, synchronised timers, regulatory countdown clocks, and notifications
5. **Phase 5**: Advisory AI assistance and LLM administration panel
6. **Phase 6**: A4 PDF reports and offline-verifiable evidence export bundle
7. **Phase 7**: Offline encrypted queue, conflict resolution UI, and OWASP ASVS Level 2 hardening

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` and set strong random secrets for `POSTGRES_PASSWORD`, `IR_APP_DB_PASSWORD`, `SESSION_SECRET`, `ENCRYPTION_KEY`, and `AUDIT_SIGNING_SECRET`.
2. Start PostgreSQL 19 and RustFS:
   ```sh
   docker compose up -d postgres rustfs
   ```
3. Install dependencies, run migrations, and seed default frameworks plus the initial administrator (`admin@ir-command.local`):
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

> **Note**: Digital evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.
