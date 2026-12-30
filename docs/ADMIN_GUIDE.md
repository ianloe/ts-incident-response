# Administrator Guide

- **Initial Sign-In**: Sign in with the seeded administrator account (`admin@ir-command.local`), immediately change the password, and enrol a WebAuthn Passkey plus TOTP MFA.
- **User & Role Management**: Create out-of-band local accounts via `/api/admin/users`. Assign per-incident roles when declaring or managing an incident.
- **Restricted Incidents**: Mark insider or sensitive cases as Restricted. They are invisible (`404`) to anyone not explicitly named in the incident membership list, including unassigned administrators.
- **LLM Administration**: Configure AI providers in the LLM Administration panel. API keys are encrypted at rest with AES-256-GCM and are write-only. Private network endpoints (such as local Ollama or vLLM) require explicitly enabling the SSRF private-network allowlist checkbox.
- **Regulatory Templates**: Review and edit statutory countdown templates under `/api/regulatory-templates`.
