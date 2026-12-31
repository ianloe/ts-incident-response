import { afterAll, beforeAll, describe, expect, it } from "vitest";
import crypto from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import net from "node:net";
import { hash as hashPassword } from "@node-rs/argon2";
import { generateSecret, generateSync } from "otplib";
import { db } from "@/db";
import { totpSecrets, users } from "@/db/schema";
import { encryptSecret } from "@/lib/crypto";

async function getFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to get free port")));
        return;
      }
      const port = addr.port;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(baseUrl: string, timeoutMs = 30_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("Built Next.js server failed to become healthy in time");
}

function buildMultipartChunkedStream(
  fields: Record<string, string>,
  fileField: { name: string; filename: string; contentType: string; sizeBytes: number; fillByte: number }
): { stream: ReadableStream<Uint8Array>; boundary: string; expectedSha256: string } {
  const boundary = `----IrCommandTestBoundary${crypto.randomBytes(8).toString("hex")}`;
  const encoder = new TextEncoder();

  let prefix = "";
  for (const [k, v] of Object.entries(fields)) {
    prefix += `--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`;
  }
  prefix += `--${boundary}\r\nContent-Disposition: form-data; name="${fileField.name}"; filename="${fileField.filename}"\r\nContent-Type: ${fileField.contentType}\r\n\r\n`;
  const suffix = `\r\n--${boundary}--\r\n`;

  const chunkBuf = Buffer.alloc(1024 * 1024, fileField.fillByte);
  const hasher = crypto.createHash("sha256");
  let remaining = fileField.sizeBytes;
  while (remaining > 0) {
    const take = Math.min(remaining, chunkBuf.length);
    hasher.update(take === chunkBuf.length ? chunkBuf : chunkBuf.subarray(0, take));
    remaining -= take;
  }
  const expectedSha256 = hasher.digest("hex");

  let sent = 0;
  let phase: "prefix" | "body" | "suffix" | "done" = "prefix";

  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (phase === "prefix") {
        controller.enqueue(encoder.encode(prefix));
        phase = "body";
        return;
      }
      if (phase === "body") {
        if (sent < fileField.sizeBytes) {
          const take = Math.min(fileField.sizeBytes - sent, chunkBuf.length);
          controller.enqueue(new Uint8Array(chunkBuf.subarray(0, take)));
          sent += take;
          return;
        }
        phase = "suffix";
      }
      if (phase === "suffix") {
        controller.enqueue(encoder.encode(suffix));
        phase = "done";
        controller.close();
      }
    },
  });

  return { stream, boundary, expectedSha256 };
}

describe("Built Next.js app upload limits (60 MB pass & >100 MB 413)", () => {
  let serverProc: ChildProcess | null = null;
  let baseUrl = "";
  let sessionCookie = "";
  let userId = "";
  let incidentId = "";
  const email = `built-upload-${Date.now()}@test.local`;
  const password = "BuiltUploadTestPassword!2026";
  const totpSecret = generateSecret();

  beforeAll(async () => {
    const port = await getFreePort();
    baseUrl = `http://127.0.0.1:${port}`;

    const pwHash = await hashPassword(password);
    const [u] = await db
      .insert(users)
      .values({
        email,
        displayName: "Built Upload Tester",
        passwordHash: pwHash,
        orgRole: "incident_commander",
        totpEnabled: true,
        mustChangePassword: false,
      })
      .returning();
    userId = u!.id;

    await db.insert(totpSecrets).values({
      userId,
      encryptedSecret: encryptSecret(totpSecret),
      verifiedAt: new Date(),
    });

    serverProc = spawn("npx", ["next", "start", "-p", String(port), "-H", "127.0.0.1"], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: "production",
        APP_URL: baseUrl,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    await waitForHealth(baseUrl);

    const totpCode = generateSync({ secret: totpSecret });
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", origin: baseUrl },
      body: JSON.stringify({ email, password, totpCode }),
    });
    expect(loginRes.status).toBe(200);
    const setCookie = loginRes.headers.get("set-cookie") ?? "";
    sessionCookie = setCookie.split(";")[0] ?? "";
    expect(sessionCookie).toContain("ir_cmd_session=");

    const incRes = await fetch(`${baseUrl}/api/incidents`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        origin: baseUrl,
        cookie: sessionCookie,
      },
      body: JSON.stringify({
        title: "Built App Upload Test Incident",
        summary: "Testing 60 MB upload and 413 limit against next start",
        severity: "sev3_medium",
        tlpLevel: "TLP:AMBER",
      }),
    });
    expect(incRes.status).toBe(201);
    const incData = await incRes.json();
    incidentId = incData.incident.id;
  }, 60_000);

  afterAll(async () => {
    if (serverProc) {
      serverProc.kill("SIGTERM");
    }
  });

  it("uploads a 60 MB file to the built app and verifies its SHA-256", async () => {
    const sizeBytes = 60 * 1024 * 1024;
    const { stream, boundary, expectedSha256 } = buildMultipartChunkedStream(
      {
        type: "digital",
        title: "60 MB Memory Capture",
        what: "60 MB binary test artefact",
        sourceSystem: "srv-upload-test",
        whereLocation: "/tmp/60mb.bin",
        howCollected: "Stream upload",
        toolUsed: "vitest",
        sha256Client: expectedSha256ForFill(sizeBytes, 0x41),
      },
      {
        name: "file",
        filename: "capture-60mb.bin",
        contentType: "application/octet-stream",
        sizeBytes,
        fillByte: 0x41,
      }
    );

    const res = await fetch(`${baseUrl}/api/incidents/${incidentId}/evidence`, {
      method: "POST",
      headers: {
        "Content-Type": `multipart/form-data; boundary=${boundary}`,
        origin: baseUrl,
        cookie: sessionCookie,
      },
      body: stream,
      // @ts-expect-error Node fetch requires duplex for ReadableStream bodies
      duplex: "half",
    });

    expect(res.status).toBe(201);
    const data = await res.json();
    expect(data.evidence.sha256Server).toBe(expectedSha256);
    expect(data.evidence.byteSize).toBe(sizeBytes);
  }, 60_000);

  it("returns 413 when uploading a chunked file over MAX_EVIDENCE_UPLOAD_BYTES (101 MB)", async () => {
    const sizeBytes = 101 * 1024 * 1024;
    const { stream, boundary } = buildMultipartChunkedStream(
      {
        type: "digital",
        title: "101 MB Oversized Capture",
        what: "Oversized binary test artefact",
        sourceSystem: "srv-upload-test",
        whereLocation: "/tmp/101mb.bin",
        howCollected: "Stream upload",
        toolUsed: "vitest",
      },
      {
        name: "file",
        filename: "capture-101mb.bin",
        contentType: "application/octet-stream",
        sizeBytes,
        fillByte: 0x42,
      }
    );

    const res = await fetch(`${baseUrl}/api/incidents/${incidentId}/evidence`, {
      method: "POST",
      headers: {
        "Content-Type": `multipart/form-data; boundary=${boundary}`,
        origin: baseUrl,
        cookie: sessionCookie,
      },
      body: stream,
      // @ts-expect-error Node fetch requires duplex for ReadableStream bodies
      duplex: "half",
    });

    expect(res.status).toBe(413);
    const data = await res.json();
    expect(data.error).toMatch(/maximum allowed size/i);
  }, 60_000);
});

function expectedSha256ForFill(sizeBytes: number, fillByte: number): string {
  const chunk = Buffer.alloc(1024 * 1024, fillByte);
  const hasher = crypto.createHash("sha256");
  let remaining = sizeBytes;
  while (remaining > 0) {
    const take = Math.min(remaining, chunk.length);
    hasher.update(take === chunk.length ? chunk : chunk.subarray(0, take));
    remaining -= take;
  }
  return hasher.digest("hex");
}
