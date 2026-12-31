# IR Command User Manual

**IR Command** | Tactics Solutions (Ian Loe)

---

## 1. Purpose and Out-of-Band Operation

IR Command is a Progressive Web App (PWA) for managing live security incidents and preserving digital evidence. It is designed to operate **out of band**, independent of corporate Active Directory, SSO, or compromised corporate networks.

---

## 2. Signing In & Account Security

### 2.1 Local Sign-In, Password Change & Mandatory MFA
1. Open IR Command in your browser (or installed PWA).
2. Enter your email address and password and select **Sign in locally**.
3. If your account is flagged for a required password change (such as first login or after an administrator reset), you will be prompted to set a new password before enrolling MFA.
4. Multi-factor authentication (TOTP authenticator or Passkey) is mandatory before accessing incidents.
5. If you lose access to your authenticator, select **Use a one-time recovery code** on the sign-in screen and enter one of your saved recovery codes (each code works once and is audited). Administrators can also reset a user's MFA from `/admin` if needed.

### 2.2 Passkeys (WebAuthn)
1. Once signed in, select **Register Passkey** in the *Out-of-Band Account Security* card to enrol a hardware key or platform authenticator.
2. On future visits, select **Sign in with Passkey (WebAuthn)** for passwordless, phishing-resistant sign-in.

### 2.3 TOTP Authenticator Setup
1. Select **Set up TOTP MFA**.
2. Scan the displayed QR code with your authenticator app (or enter the secret manually).
3. Enter the 6-digit verification code and select **Verify TOTP**.

---

## 3. Declaring & Managing Incidents

### 3.1 Declaring an Incident
Administrators and Incident Commanders can select **Declare incident**:
- **Title & Initial Summary**: Concise description of what was observed.
- **Severity**: `SEV 1: Critical`, `SEV 2: High`, `SEV 3: Medium`, or `SEV 4: Low` (always shown with both icon and text label).
- **TLP 2.0 Marking**: `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, or `TLP:RED`.
- **Restricted Incident**: Hides the incident completely (`404`) from anyone not explicitly assigned to it, including unassigned administrators, and switches external AI off by default.
- **Exercise Mode**: Marks the incident as a tabletop drill so it is excluded from live MTTD/MTTA/MTTC/MTTR statistics.

### 3.2 Elapsed Timers & Lifecycle Timestamps
- Every active incident displays a live **Elapsed Timer** synchronised with server UTC time so all responders see the exact same elapsed duration.
- Times are stored in UTC and displayed in your configured timezone (default `Asia/Singapore`) with the offset shown.
- Lifecycle timestamps (`occurred`, `detected`, `reported`, `declared`, `contained`, `eradicated`, `recovered`, `closed`) require a written reason for any correction, which is recorded in the audit log.

### 3.3 War Room View
Select **War Room view** from the operations metrics bar (or navigate to `/war-room`) for a high-contrast, large-screen live board showing open incidents, severity, TLP markings, current phase, and elapsed timers.

---

## 4. Evidence Capture & Chain of Custody

> **ISO/IEC 27037 Notice**: Evidence handling aligns with ISO/IEC 27037 principles. This tool supports, but does not by itself guarantee, legal admissibility.

### 4.1 Capturing Digital or Physical Evidence
1. Inside an incident, select **Capture evidence**.
2. Choose **Digital artefact (Object Lock WORM)** or **Physical item (QR tag)**.
3. Complete all mandatory custody fields: *Title*, *What was collected*, *Source system*, *Where collected*, *How collected*, and *Tool used*.
4. For digital files, select the file: the browser computes its **SHA-256** hash before upload. The server recomputes SHA-256 on arrival and rejects any mismatch.
5. Clock drift between your device and the server (`> 5000 ms`) is automatically flagged.
6. Originals are locked in RustFS Object Lock storage (`COMPLIANCE` mode). Previews, redactions, and annotations are stored as separate derived objects linked to the original.

### 4.2 QR Labels, Quarantine Rescan, Custody Transfers, Legal Hold & Disposal
- **QR Labels**: Select **QR label** on any item to view or print an SVG QR tag containing the tag number, incident reference, and TLP marking.
- **Malware Quarantine & Rescan**: Uploads are scanned via ClamAV (`clamd`). If ClamAV is temporarily unavailable, the file is held in quarantine (`423 Locked` on download) until an authorised user runs an audited **Rescan** once ClamAV is online.
- **Downloads**: Digital downloads require `evidence:download` and a stated purpose, are logged in the custody ledger, and are served as sandboxed attachments (`Content-Disposition: attachment`) to prevent inline execution.
- **Custody Transfers**: Initiated as a 24-hour expiring request (`accept`, `reject`, or `cancel`); only the named recipient can accept and must re-authenticate with a password or passkey on that action.
- **Legal Hold & Disposal**: Legal/Privacy or Evidence Custodians can place or release Legal Hold. Disposal is blocked while Legal Hold is active and requires two distinct approvers (neither being the requester).

### 4.3 Verifying Integrity
Select **Verify integrity** on an incident (or **Verify audit chain** globally) to re-download every digital evidence object from RustFS, recompute its SHA-256 hash, and verify the entire hash-chained `audit_log`.

---

## 5. Playbooks, Frameworks & Collaboration

Each incident provides tabbed workspaces:
- **Playbooks**: Start a versioned playbook (the incident stays pinned to the version it started with). Follow RFC 3227 order-of-volatility warnings, complete required fields, or skip a step with a mandatory reason. Use the **Switch framework** dropdown to move between NIST SP 800-61 Rev. 3, SANS PICERL, ISO/IEC 27035, CISA, and Custom without losing data.
- **Regulatory Clocks**: Start statutory countdowns (Singapore PDPA 72h, Singapore Cybersecurity Act CII 2h, MAS TRM 1h and 14d, GDPR 72h), monitor amber/red thresholds, and record submission references.
- **Timeline**: Unified view of automatic system audit events and manual observations (keeping `eventTime` separate from `entryTime`).
- **Tasks**: Track assignments and due times with optimistic concurrency protection (`409 Conflict` if edited concurrently).
- **Chat & Handover**: Record incident communications with `@mentions` and mark shift handover notes.
- **IOCs**: Record indicators with automatic defanging (`hxxps://`, `[.]`, `[@]`) and export as CSV or STIX 2.1 JSON bundles.
- **Assets**: Track affected hosts, accounts, cloud tenants, applications, and devices with containment status.
- **Members & Pending Role Approvals**: Assign incident roles with server-side safeguards (nobody can change their own role or remove the last Incident Commander; administrator grants of evidence roles require a second approver in the **Pending Role Approvals** panel).

---

## 6. Advisory AI Assistance

- **Human-in-the-Loop**: AI is strictly advisory. It cannot modify records, send messages, or execute containment actions.
- **Pre-Send Preview & Redaction**: Secrets and personal data are redacted by default. Select **Preview payload** to inspect the exact text that will be sent before clicking **Confirm & send**.
- **Accepting Output**: All AI responses are labelled `AI ADVISORY`, rendered as plain text only, cite source record IDs, and must be explicitly accepted by a person (**Accept into record**) to be marked accepted.
- **Disabling AI**: Restricted incidents default AI to off and cannot disable redaction; only an Incident Commander can toggle AI on an incident.
- **LLM Administration (`/admin`)**: Administrators can configure any of the 8 provider presets, click **Test & fetch models** to discover available models, set daily token and spend limits, map feature routes, or click **Remove** to delete a provider.

---

## 7. PDF Reports & Evidence Export Bundles

Open the **Reports & Export** tab:
- **Generate & Approve A4 PDF**: Users with `report:generate` can generate Executive Summary, Full Technical Report, Chain of Custody Certificate, Regulator Notification Draft, or Post-Incident Review drafts (with an optional **Redacted variant**). Drafts carry a `DRAFT` watermark and are visible only to generators and approvers until approved (`report:approve`) by a different user over the stored Object Lock PDF. Executives can access approved reports only, and External Parties can access approved redacted reports only. Every download is audited.
- **Export Evidence Bundle (.zip)**: Downloads a ZIP archive containing all digital originals, `manifest.json` (SHA-256 hashes), `custody-ledger.json`, Ed25519 signatures (`manifest.sig` and `custody-ledger.sig`), `public-key.pem` (compare its SHA-256 fingerprint against the key shown in `/admin`), and standalone offline verification scripts (`verify-bundle.sh` and `verify-bundle.py`) that fail on missing or unexpected files anywhere in the archive.

---

## 8. Working Offline

- **Status Indicator**: The top bar displays **Online** or **Offline** along with the count of queued items.
- **Encrypted Local Queue**: Queued captures, evidence files, and forms are encrypted in IndexedDB using AES-GCM with a non-extractable `CryptoKey`, preserving the original capture timestamp and SHA-256 hash.
- **Sync Conflicts**: If a queued edit conflicts (`409`) with a newer server version when reconnecting, IR Command displays a **Sync Conflict Detected** banner so you can resolve it manually.
- **Session Expiry, Sign-Out & Revocation**: Normal session expiry preserves your user-bound offline queue until you sign back in and sync or explicitly confirm deletion. Signing out with unsynced items prompts a warning; remote session revocation or signing in as a different user wipes local offline caches.
