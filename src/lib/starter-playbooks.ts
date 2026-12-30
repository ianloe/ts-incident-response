export interface PlaybookStepDef {
  id: string;
  title: string;
  canonicalPhase: "preparation" | "detection" | "containment" | "eradication" | "recovery" | "lessons";
  volatilityOrder?: number;
  destructiveWarning?: string;
  plainHelp: string;
  whyItMatters: string;
  fields: Array<{
    key: string;
    label: string;
    type: "text" | "textarea" | "select" | "checkbox";
    required: boolean;
    options?: string[];
  }>;
  branches?: Array<{ whenField: string; equals: string; nextStepId: string }>;
}

export interface StarterPlaybookDef {
  slug: string;
  title: string;
  incidentType: string;
  description: string;
  stepsJson: PlaybookStepDef[];
}

export const STARTER_PLAYBOOKS: StarterPlaybookDef[] = [
  {
    slug: "ransomware",
    title: "Ransomware Response",
    incidentType: "ransomware",
    description: "Guided containment, volatile evidence capture, and safe recovery for ransomware outbreaks.",
    stepsJson: [
      {
        id: "rw-triage",
        title: "Confirm scope and preserve volatile state",
        canonicalPhase: "detection",
        volatilityOrder: 1,
        destructiveWarning: "Do not reboot or reimage affected hosts before capturing volatile memory and active network connections (RFC 3227).",
        plainHelp: "Identify affected hosts, ransom note details, and whether encryption is still actively spreading.",
        whyItMatters: "Rebooting destroys decryption keys in memory and active C2 network sockets.",
        fields: [
          { key: "patientZero", label: "Suspected initial host or account", type: "text", required: true },
          { key: "activeSpread", label: "Is encryption still spreading?", type: "select", required: true, options: ["yes", "no", "unknown"] },
        ],
        branches: [{ whenField: "activeSpread", equals: "yes", nextStepId: "rw-isolate" }],
      },
      {
        id: "rw-isolate",
        title: "Network isolate affected segments",
        canonicalPhase: "containment",
        destructiveWarning: "Isolate via EDR or switch port shutdown rather than powering off hosts.",
        plainHelp: "Contain lateral movement by disabling SMB/RDP between segments and isolating infected endpoints.",
        whyItMatters: "Stops ransomware from reaching backup servers and domain controllers.",
        fields: [
          { key: "isolatedHosts", label: "Hosts or VLANs isolated", type: "textarea", required: true },
          { key: "backupsVerifiedOffline", label: "Immutable/offline backups verified safe", type: "checkbox", required: true },
        ],
      },
      {
        id: "rw-recover",
        title: "Eradicate persistence and restore from clean backups",
        canonicalPhase: "recovery",
        plainHelp: "Rebuild compromised hosts from known-good images and rotate all domain and service credentials.",
        whyItMatters: "Restoring over an uncleaned host invites immediate re-encryption.",
        fields: [
          { key: "recoverySummary", label: "Restoration and credential rotation summary", type: "textarea", required: true },
        ],
      },
    ],
  },
  {
    slug: "bec",
    title: "Business Email Compromise (BEC)",
    incidentType: "bec",
    description: "Response for compromised corporate mailboxes, inbox rules, and fraudulent payment requests.",
    stepsJson: [
      {
        id: "bec-contain",
        title: "Revoke sessions and capture mailbox audit logs",
        canonicalPhase: "containment",
        volatilityOrder: 2,
        plainHelp: "Revoke all active OAuth/refresh tokens, reset credentials, and export sign-in and inbox rule logs before deleting attacker rules.",
        whyItMatters: "Attacker forwarding rules and OAuth app consents persist after a simple password reset.",
        fields: [
          { key: "compromisedMailbox", label: "Compromised email address", type: "text", required: true },
          { key: "wireFraudSuspected", label: "Any financial transfer requested or sent?", type: "select", required: true, options: ["yes", "no", "unknown"] },
        ],
        branches: [{ whenField: "wireFraudSuspected", equals: "yes", nextStepId: "bec-bank" }],
      },
      {
        id: "bec-bank",
        title: "Initiate bank recall and notify finance",
        canonicalPhase: "containment",
        plainHelp: "Contact the receiving and sending banks immediately with transaction references to freeze funds.",
        whyItMatters: "SWIFT/FAST recall success drops sharply after the first few hours.",
        fields: [
          { key: "bankRecallRef", label: "Bank recall reference and timestamp", type: "text", required: true },
        ],
      },
      {
        id: "bec-eradicate",
        title: "Remove malicious inbox rules and OAuth grants",
        canonicalPhase: "eradication",
        plainHelp: "Remove attacker forwarding rules, delegates, and suspicious enterprise app consents; notify external recipients if needed.",
        whyItMatters: "Prevents silent re-entry and ongoing data exfiltration.",
        fields: [
          { key: "rulesRemoved", label: "Rules and OAuth grants removed", type: "textarea", required: true },
        ],
      },
    ],
  },
  {
    slug: "phishing",
    title: "Phishing Campaign",
    incidentType: "phishing",
    description: "Triage, header analysis, mailbox purge, and clicker containment for phishing.",
    stepsJson: [
      {
        id: "ph-analyse",
        title: "Preserve original message headers and attachments",
        canonicalPhase: "detection",
        volatilityOrder: 2,
        plainHelp: "Export the raw .eml/.msg file with full SMTP headers and record sender IPs, SPF/DKIM/DMARC results, and lure URLs.",
        whyItMatters: "Purging emails before capturing one copy destroys forensic attribution.",
        fields: [
          { key: "senderAddress", label: "Sender / Return-Path address", type: "text", required: true },
          { key: "usersClicked", label: "Did any user submit credentials or run attachments?", type: "select", required: true, options: ["yes", "no", "unknown"] },
        ],
      },
      {
        id: "ph-purge",
        title: "Purge campaign and contain affected users",
        canonicalPhase: "containment",
        plainHelp: "Block sender domain/URLs at SEG/proxy, purge delivered copies, and reset sessions for anyone who clicked.",
        whyItMatters: "Limits further clicks and stops credential harvesting.",
        fields: [
          { key: "purgedCount", label: "Number of mailboxes purged", type: "text", required: true },
        ],
      },
    ],
  },
  {
    slug: "personal-data-breach",
    title: "Personal Data Breach",
    incidentType: "personal_data_breach",
    description: "Assessment of affected data subjects, harm thresholds, and regulatory notification readiness.",
    stepsJson: [
      {
        id: "pdb-assess",
        title: "Scope affected personal data categories and volume",
        canonicalPhase: "detection",
        plainHelp: "Determine exact fields exposed (NRIC/passport, financial, health, credentials) and estimated count of individuals.",
        whyItMatters: "Drives statutory notification clocks (e.g. PDPA 500-individual or significant harm thresholds, GDPR 72-hour rule).",
        fields: [
          { key: "dataCategories", label: "Categories of personal data exposed", type: "textarea", required: true },
          { key: "estimatedIndividuals", label: "Estimated number of affected individuals", type: "text", required: true },
        ],
      },
      {
        id: "pdb-notify",
        title: "Engage Legal/Privacy and DPO for notification decision",
        canonicalPhase: "containment",
        plainHelp: "Document the notifiability assessment and start regulatory countdown clocks if notifiable.",
        whyItMatters: "Late or undocumented breach assessments carry severe statutory penalties.",
        fields: [
          { key: "dpoNotified", label: "DPO / Legal Privacy briefed", type: "checkbox", required: true },
        ],
      },
    ],
  },
  {
    slug: "credential-compromise",
    title: "Credential or Identity Compromise",
    incidentType: "credential_compromise",
    description: "Containment for leaked passwords, MFA fatigue, or stolen Kerberos/SAML tokens.",
    stepsJson: [
      {
        id: "cred-revoke",
        title: "Capture authentication logs and revoke active tokens",
        canonicalPhase: "containment",
        volatilityOrder: 1,
        plainHelp: "Export IdP sign-in logs, revoke refresh tokens/sessions, and reset passwords plus MFA registrations if compromised.",
        whyItMatters: "Active session cookies and PRT tokens remain valid after password changes unless explicitly revoked.",
        fields: [
          { key: "affectedAccounts", label: "Affected user or service accounts", type: "textarea", required: true },
          { key: "tokensRevoked", label: "All active sessions and tokens revoked", type: "checkbox", required: true },
        ],
      },
    ],
  },
  {
    slug: "cloud-account-compromise",
    title: "Cloud Account Compromise",
    incidentType: "cloud_account_compromise",
    description: "Response for compromised AWS/Azure/GCP IAM roles, API keys, or console sessions.",
    stepsJson: [
      {
        id: "cld-contain",
        title: "Quarantine IAM principal and preserve CloudTrail/Activity logs",
        canonicalPhase: "containment",
        volatilityOrder: 2,
        destructiveWarning: "Do not delete the compromised IAM user/role before capturing its policy history and CloudTrail events.",
        plainHelp: "Attach an explicit deny-all policy or disable access keys rather than deleting the identity.",
        whyItMatters: "Deleting IAM principals can break forensic correlation and hide persistence.",
        fields: [
          { key: "cloudProvider", label: "Cloud provider and account/subscription ID", type: "text", required: true },
          { key: "principalArn", label: "Compromised IAM principal / key ID", type: "text", required: true },
        ],
      },
    ],
  },
  {
    slug: "insider-threat",
    title: "Insider Threat",
    incidentType: "insider_threat",
    description: "Discreet evidence preservation and HR/Legal coordination for suspected insider activity.",
    stepsJson: [
      {
        id: "ins-preserve",
        title: "Enable restricted access and covertly preserve audit logs",
        canonicalPhase: "detection",
        volatilityOrder: 1,
        destructiveWarning: "Ensure this incident is marked Restricted. Do not alert the subject before Legal and HR approve.",
        plainHelp: "Snapshot DLP, proxy, badge access, and endpoint telemetry into Object Lock storage.",
        whyItMatters: "Premature confrontation risks evidence destruction or retaliation.",
        fields: [
          { key: "legalHrApproved", label: "Legal and HR coordination confirmed", type: "checkbox", required: true },
          { key: "preservedSources", label: "Log sources preserved", type: "textarea", required: true },
        ],
      },
    ],
  },
  {
    slug: "ddos",
    title: "Distributed Denial of Service (DDoS)",
    incidentType: "ddos",
    description: "Traffic profiling, upstream scrubbing activation, and service continuity.",
    stepsJson: [
      {
        id: "ddos-profile",
        title: "Profile attack vector and engage upstream scrubbing",
        canonicalPhase: "containment",
        plainHelp: "Capture NetFlow/PCAP samples, identify volumetric vs application-layer vectors, and enable WAF/scrubbing rules.",
        whyItMatters: "Distinguishes genuine DDoS from a smokescreen covering simultaneous intrusion.",
        fields: [
          { key: "attackVector", label: "Observed vector (SYN flood, HTTP flood, amplification)", type: "text", required: true },
          { key: "mitigationActive", label: "Upstream scrubbing or rate limiting active", type: "checkbox", required: true },
        ],
      },
    ],
  },
  {
    slug: "web-app-compromise",
    title: "Web Application Compromise",
    incidentType: "web_app_compromise",
    description: "Triage for web shells, SQL injection, supply-chain script injection, or API abuse.",
    stepsJson: [
      {
        id: "web-triage",
        title: "Preserve web server logs, memory, and modified files",
        canonicalPhase: "detection",
        volatilityOrder: 1,
        destructiveWarning: "Do not restart the web server or overwrite container layers before capturing volatile state and access logs.",
        plainHelp: "Collect reverse-proxy logs, application error logs, and diff deployed files against source control.",
        whyItMatters: "Ephemeral containers lose web shells and in-memory payloads on restart.",
        fields: [
          { key: "targetApp", label: "Affected application and URL", type: "text", required: true },
          { key: "exploitVector", label: "Suspected vulnerability or entry point", type: "textarea", required: true },
        ],
      },
    ],
  },
  {
    slug: "lost-stolen-device",
    title: "Lost or Stolen Device",
    incidentType: "lost_stolen_device",
    description: "Encryption verification, session revocation, and remote wipe decision.",
    stepsJson: [
      {
        id: "dev-contain",
        title: "Verify disk encryption and revoke device certificates",
        canonicalPhase: "containment",
        destructiveWarning: "Confirm whether forensic preservation is required before issuing a remote wipe.",
        plainHelp: "Check MDM encryption escrow status, revoke VPN/Wi-Fi certificates, and disable user tokens.",
        whyItMatters: "Remote wipe destroys local logs if the device is later recovered.",
        fields: [
          { key: "deviceId", label: "Device serial / MDM ID", type: "text", required: true },
          { key: "encryptionVerified", label: "Full-disk encryption verified active", type: "checkbox", required: true },
        ],
      },
    ],
  },
  {
    slug: "supplier-compromise",
    title: "Supplier or Third-Party Compromise",
    incidentType: "supplier_compromise",
    description: "Isolation of vendor connections, API keys, and shared data flows.",
    stepsJson: [
      {
        id: "sup-isolate",
        title: "Suspend supplier integrations and audit recent data transfers",
        canonicalPhase: "containment",
        plainHelp: "Disable vendor VPNs, SFTP accounts, SSO federation, and OAuth/API tokens while requesting supplier IoCs.",
        whyItMatters: "Prevents lateral movement from a compromised vendor into your environment.",
        fields: [
          { key: "supplierName", label: "Supplier name and integration scope", type: "text", required: true },
          { key: "integrationsSuspended", label: "Vendor access and tokens suspended", type: "checkbox", required: true },
        ],
      },
    ],
  },
  {
    slug: "ai-system-incident",
    title: "AI System Incident",
    incidentType: "ai_system_incident",
    description: "Response for prompt injection, training/RAG data leakage, or autonomous agent misuse.",
    stepsJson: [
      {
        id: "ai-contain",
        title: "Preserve prompt/tool logs and disable autonomous tool execution",
        canonicalPhase: "containment",
        volatilityOrder: 1,
        plainHelp: "Capture raw user prompts, retrieved RAG context, model outputs, and tool-call traces. Switch agent to read-only or offline.",
        whyItMatters: "Indirect prompt injection via external documents can trigger unintended tool calls or data exfiltration.",
        fields: [
          { key: "aiSystemName", label: "Affected AI model, agent, or RAG store", type: "text", required: true },
          { key: "failureMode", label: "Primary failure mode", type: "select", required: true, options: ["prompt_injection", "data_leakage", "agent_misuse", "model_abuse"] },
          { key: "toolsDisabled", label: "Autonomous/side-effect tools disabled", type: "checkbox", required: true },
        ],
      },
    ],
  },
];
