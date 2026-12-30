import { expect, test } from "@playwright/test";

test.describe("Phase 1: Auth, Incidents, Restricted Isolation & Audit Chain", () => {
  test("signs in as seeded admin, declares an incident, and verifies audit chain", async ({
    page,
  }) => {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "IR Command" })).toBeVisible();

    await page.getByLabel("Email address").fill("admin@ir-command.local");
    await page.getByLabel("Password").fill("ChangeMeImmediately!2026");
    await page.getByRole("button", { name: "Sign in locally" }).click();

    await expect(page.getByRole("heading", { name: "Assigned Incidents" })).toBeVisible();

    await page.getByRole("button", { name: "Declare incident" }).click();
    await page.getByLabel("Incident title").fill("Playwright Phase 1 Verification Incident");
    await page.getByRole("button", { name: "Confirm declaration" }).click();

    await expect(page.getByText("Playwright Phase 1 Verification Incident")).toBeVisible();

    await page.getByRole("button", { name: "Verify audit chain" }).click();
    await expect(page.getByText(/Status: VALID/)).toBeVisible();
  });
});
