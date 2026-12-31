import crypto from "node:crypto";

const ALGORITHM = "aes-256-gcm";

const PLACEHOLDER_PATTERNS = [
  /^REPLACE_WITH_/i,
  /^change_me_/i,
  /^dev-.*-do-not-use-in-prod$/i,
  /^0123456789abcdef/i,
  /^fedcba9876543210/i,
  /^abcdef0123456789/i,
  /^rustfsadmin$/i,
];

function isPlaceholderSecret(val: string): boolean {
  return PLACEHOLDER_PATTERNS.some((re) => re.test(val.trim()));
}

function getKeyFromEnv(envVar: string, fallbackDev: string): Buffer {
  const raw = process.env[envVar];
  if (!raw || (process.env.NODE_ENV === "production" && isPlaceholderSecret(raw))) {
    if (process.env.NODE_ENV === "production") {
      throw new Error(`Missing or placeholder secret environment variable: ${envVar}`);
    }
    return crypto.createHash("sha256").update(fallbackDev).digest();
  }
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  return crypto.createHash("sha256").update(raw).digest();
}

export function assertProductionSecrets(): void {
  if (process.env.NODE_ENV !== "production") return;
  const required = [
    "ENCRYPTION_KEY",
    "AUDIT_SIGNING_SECRET",
    "DATABASE_URL",
    "S3_ACCESS_KEY",
    "S3_SECRET_KEY",
  ];
  for (const name of required) {
    const val = process.env[name];
    if (!val || isPlaceholderSecret(val)) {
      throw new Error(`Missing or placeholder secret environment variable in production: ${name}`);
    }
  }
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function hmacSha256Hex(input: string, secretEnv = "AUDIT_SIGNING_SECRET"): string {
  const key = getKeyFromEnv(secretEnv, "dev-audit-signing-secret-do-not-use-in-prod");
  return crypto.createHmac("sha256", key).update(input).digest("hex");
}

export function encryptSecret(plaintext: string): string {
  const key = getKeyFromEnv("ENCRYPTION_KEY", "dev-encryption-key-do-not-use-in-prod");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("base64url")}.${tag.toString("base64url")}.${encrypted.toString("base64url")}`;
}

export function decryptSecret(ciphertext: string): string {
  const parts = ciphertext.split(".");
  if (parts.length !== 3) {
    throw new Error("Invalid encrypted secret format");
  }
  const [ivB64, tagB64, dataB64] = parts as [string, string, string];
  const key = getKeyFromEnv("ENCRYPTION_KEY", "dev-encryption-key-do-not-use-in-prod");
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    key,
    Buffer.from(ivB64, "base64url")
  );
  decipher.setAuthTag(Buffer.from(tagB64, "base64url"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataB64, "base64url")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}
