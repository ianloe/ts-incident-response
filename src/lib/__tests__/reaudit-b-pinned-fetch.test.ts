import { describe, expect, it } from "vitest";
import http from "node:http";
import { pinnedFetch } from "@/lib/ssrf";

describe("Re-audit Task B: pinnedFetch custom lookup with { all: true }", () => {
  it("completes a real HTTP request to a local server via hostname (localhost)", async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => server.listen(0, resolve));
    const addr = server.address() as { port: number };

    try {
      const res = await pinnedFetch(
        `http://localhost:${addr.port}/health`,
        { method: "GET", timeoutMs: 5000 },
        true
      );
      expect(res.ok).toBe(true);
      expect(res.status).toBe(200);
      expect(JSON.parse(res.text)).toEqual({ ok: true });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
