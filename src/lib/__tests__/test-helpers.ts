import { vi } from "vitest";
import { createSession, SESSION_COOKIE_NAME } from "../auth";

let activeCookies: Record<string, string> = {};
let activeHeaders: Record<string, string> = {
  host: "localhost:3000",
  origin: "http://localhost:3000",
};

vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) =>
      activeCookies[name] !== undefined ? { name, value: activeCookies[name] } : undefined,
    set: (name: string, value: string) => {
      activeCookies[name] = value;
    },
    delete: (name: string) => {
      delete activeCookies[name];
    },
  }),
  headers: async () => new Headers(activeHeaders),
}));

export async function actAsUser(userId: string, mfaVerified = true) {
  const { rawToken, sessionId } = await createSession({
    userId,
    mfaVerified,
    userAgent: "vitest",
    ipAddress: "127.0.0.1",
  });
  activeCookies = { [SESSION_COOKIE_NAME]: rawToken };
  activeHeaders = {
    host: "localhost:3000",
    origin: "http://localhost:3000",
  };
  return sessionId;
}

export function clearActingUser() {
  activeCookies = {};
}
