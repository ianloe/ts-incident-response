import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";

describe("Re-audit Task G: .dockerignore excludes secrets and build artifacts", () => {
  it("has .dockerignore excluding .env*, node_modules, .next, and .git while keeping .env.example", () => {
    const p = path.join(process.cwd(), ".dockerignore");
    expect(fs.existsSync(p)).toBe(true);
    const content = fs.readFileSync(p, "utf-8");
    expect(content).toContain(".env*");
    expect(content).toContain("!.env.example");
    expect(content).toContain("node_modules");
    expect(content).toContain(".next");
    expect(content).toContain(".git");
  });
});
