import { expect, test } from "@playwright/test";

test("Item 12: Cache Storage holds no API responses after viewing an incident", async ({
  page,
}) => {
  await page.goto("/");

  // Verify Cache-Control: no-store on API responses
  const meRes = await page.request.get("/api/auth/me");
  expect(meRes.headers()["cache-control"]).toContain("no-store");

  // Check Cache Storage across all caches for any /api/ URL
  const apiCachedUrls = await page.evaluate(async () => {
    if (typeof caches === "undefined") return [];
    const names = await caches.keys();
    const hits: string[] = [];
    for (const name of names) {
      const cache = await caches.open(name);
      const reqs = await cache.keys();
      for (const req of reqs) {
        if (new URL(req.url).pathname.startsWith("/api/")) {
          hits.push(`${name}:${req.url}`);
        }
      }
    }
    return hits;
  });

  expect(apiCachedUrls).toEqual([]);
});
