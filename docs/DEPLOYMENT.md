# Deployment Guide

1. Provision an isolated out-of-band host or VPC separate from corporate Active Directory and primary production networks.
2. Place IR Command behind a TLS-terminating reverse proxy (Caddy or Nginx) with HSTS enabled, because WebAuthn Passkeys and Service Workers require a secure HTTPS origin in production.
3. Copy `.env.example` to `.env` and configure strong random 32-byte secrets for `SESSION_SECRET`, `ENCRYPTION_KEY`, and `AUDIT_SIGNING_SECRET`.
4. Set `WEBAUTHN_RP_ID` and `WEBAUTHN_ORIGIN` to match your public HTTPS domain.
5. Start services:
   ```sh
   docker compose up -d postgres rustfs
   npm run db:migrate
   npm run db:seed
   ```
6. Build and run the application container using the provided `Dockerfile`.
