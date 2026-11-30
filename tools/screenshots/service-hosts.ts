// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Build broker-ui first, then run with bun from tools/screenshots.
import assert from "node:assert/strict";
import { join } from "node:path";
import { chromium } from "playwright";

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const origin = "http://console.test";
  const template = {
    id: "example", version: 1, name: "Example", description: "", kind: "http",
    hosts: ["default.example.com"], host_override: { allowed: true, required: false },
    allow: { paths: ["/*"], methods: ["*"] }, credential_fields: [{ name: "key", label: "Key", required: true }],
    injection: { method: "bearer", field: "key" },
  };
  await page.route(origin + "/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (!path.startsWith("/api/v1/")) return route.fulfill({
      path: join(import.meta.dir, "../../broker-ui/dist", path === "/" ? "index.html" : path),
    });
    if (path.includes("/auth/")) return route.fulfill({ json: {
      user: { username: "editor", role: "user" }, csrf_token: "fixture",
      vaults: [{ vault_id: "v", role: "admin" }],
    } });
    if (path.endsWith("/templates")) return route.fulfill({ json: [{ template, status: "approved" }] });
    if (path.endsWith("/credentials") && route.request().method() === "POST")
      return route.fulfill({ status: 503, body: "fixture stops at the credential request" });
    const items = path.endsWith("/vaults") ? [{ id: "v", name: "Work" }] : [];
    return route.fulfill({ json: { items, total: items.length, page: 1, page_size: 100 } });
  });
  await page.goto(origin + "/#/add-service/example?vault=v");
  const advanced = page.getByRole("button", { name: "Custom hosts and headers" });
  await advanced.click();
  const input = page.getByLabel("Destination hosts");
  const save = page.getByRole("button", { name: "Add service", exact: true });
  await input.fill(",");
  assert(await save.isDisabled());
  await input.fill("https://api.example.com/only-here");
  assert(await save.isDisabled());
  await input.fill("api.example.com, uploads.example.com:8443\napi.example.com");
  await advanced.click();
  const summary = page.locator("aside").filter({ hasText: "What will be created" });
  assert(await summary.getByText("api.example.com", { exact: true }).isVisible());
  assert(await summary.getByText("uploads.example.com:8443").isVisible());
  assert.equal(await summary.getByText("default.example.com").count(), 0);
  await page.locator("#secret-key").fill("fixture");
  const request = page.waitForRequest(r => r.method() === "POST" && r.url().endsWith("/credentials"));
  await save.click();
  assert.deepEqual((await request).postDataJSON().host_override, ["api.example.com", "uploads.example.com:8443"]);
  console.log("Multi-host entry, preview and submission passed.");
} finally {
  await browser.close();
}
