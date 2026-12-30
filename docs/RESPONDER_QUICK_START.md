# Responder Quick Start

1. **Sign In Out of Band**: Use your local IR Command credentials and Passkey/TOTP MFA.
2. **Capture Evidence Safely**:
   - Follow RFC 3227 order of volatility (capture memory and active network connections before rebooting or reimaging).
   - Select digital or physical evidence; the browser computes SHA-256 before upload, and the server verifies it before locking the original in RustFS Object Lock storage.
   - Note any clock drift warnings if your device clock differs from server time.
3. **Follow Playbooks**: Open the Playbooks tab to work through versioned checklists. Skipping a step requires a mandatory reason.
4. **Offline Mode**: Assigned incidents and queued captures are encrypted locally in IndexedDB with their original capture timestamp and SHA-256. Any `409 Conflict` on reconnect is flagged for manual resolution.
