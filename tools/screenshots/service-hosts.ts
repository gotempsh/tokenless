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
    hosts: ["default.example.com"], host_override: { allowed: true, required: false, label: "Service endpoint" },
    allow: { paths: ["/*"], methods: ["*"] }, credential_fields: [{ name: "key", label: "Key", required: true }],
    injection: { method: "bearer", field: "key" },
  };
  const destinations = ["api.example.com", "uploads.example.com:8443"];
  const bundle = { id: "b", name: "Readers", rule_ids: [] };
  let credentialPosts = 0;
  let rulePosts = 0;
  let bundlePatches = 0;
  let releaseRule!: () => void;
  const pendingRule = new Promise<void>(resolve => { releaseRule = resolve; });
  await page.route(origin + "/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (!path.startsWith("/api/v1/")) return route.fulfill({
      path: join(import.meta.dir, "../../broker-ui/dist", path === "/" ? "index.html" : path),
    });
    if (path.includes("/auth/")) return route.fulfill({ json: {
      user: { username: "editor", role: "user" }, csrf_token: "fixture",
      vaults: [{ vault_id: "v", role: "admin" }],
    } });
    if (path.endsWith("/templates")) return route.fulfill({ json: [{ template, status: "approved" }] });
    if (path.endsWith("/credentials") && route.request().method() === "POST") {
      credentialPosts++;
      const body = route.request().postDataJSON();
      assert.deepEqual(body.host_override, destinations);
      return route.fulfill({ status: 201, json: { id: "c", name: body.name, host_override: body.host_override } });
    }
    if (path.endsWith("/rules") && route.request().method() === "POST") {
      assert.equal(route.request().postDataJSON().credential_id, "c");
      if (++rulePosts === 1) {
        await pendingRule;
        return route.fulfill({ status: 503, body: "fixture rule failure" });
      }
      return route.fulfill({ status: 201, json: { id: "r", name: "Example", allow: { hosts: destinations } } });
    }
    if (path.endsWith("/bundles/b")) {
      if (route.request().method() === "PATCH") {
        const { rule_ids } = route.request().postDataJSON();
        assert.deepEqual(rule_ids, ["r"]);
        if (++bundlePatches === 1) return route.fulfill({ status: 503, body: "fixture bundle failure" });
        return route.fulfill({ json: { ...bundle, rule_ids } });
      }
      return route.fulfill({ json: bundle });
    }
    const items = path.endsWith("/vaults") ? [{ id: "v", name: "Work" }] : path.endsWith("/bundles") ? [bundle] : [];
    return route.fulfill({ json: { items, total: items.length, page: 1, page_size: 100 } });
  });
  await page.goto(origin + "/#/add-service/example?vault=v&bundle=b");
  const advanced = page.getByRole("button", { name: "Custom hosts and headers" });
  await advanced.click();
  const input = page.getByLabel("Service endpoint");
  const save = page.getByRole("button", { name: "Add to Readers", exact: true });
  await input.fill(",");
  assert(await save.isDisabled());
  await advanced.click();
  assert(await page.getByText("Enter at least one destination host.").isVisible());
  assert(await save.isDisabled());
  await advanced.click();
  for (const suffix of ["/only-here", "?team", "#team"]) {
    await input.fill("\u0085https://api.example.com" + suffix);
    assert(await save.isDisabled());
    assert.equal(await input.getAttribute("aria-invalid"), "true");
  }
  await input.blur();
  await input.focus();
  assert.equal(await input.getAttribute("aria-invalid"), "true");
  const errorId = await input.getAttribute("aria-describedby");
  assert(errorId);
  assert.equal(await page.locator(`#${errorId}`).textContent(), "Enter a host without a path, query or fragment.");
  const summary = page.locator("aside").filter({ hasText: "What will be created" });
  await input.evaluate(element => {
    const hosts = Array.from({ length: 10000 }, (_, i) => `service-${i}.example.com`).join("\n");
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(element, hosts);
    element.dispatchEvent(new Event("input", { bubbles: true }));
  });
  const showAll = summary.getByRole("button", { name: "View all 10000 destinations" });
  const allHosts = summary.getByRole("textbox", { name: "All destination hosts" });
  await showAll.waitFor();
  assert.equal(await allHosts.count(), 0);
  await showAll.click();
  assert.equal(await allHosts.inputValue(), await input.inputValue());
  assert(await allHosts.evaluate(element => (element as HTMLTextAreaElement).readOnly));
  await summary.getByRole("button", { name: "Hide all 10000 destinations" }).click();
  assert.equal(await allHosts.count(), 0);
  assert.equal(await summary.getByText(/^service-\d+\.example\.com$/).count(), 8);
  await input.fill("api.example.com, uploads.example.com:8443\nAPI.EXAMPLE.COM:443, https:// api.example.com/, api.example.com:+443, uploads.example.com:+8443,\u0085");
  await advanced.click();
  assert(await summary.getByText("api.example.com", { exact: true }).isVisible());
  assert(await summary.getByText("uploads.example.com:8443").isVisible());
  assert.equal(await summary.getByText("default.example.com").count(), 0);
  await page.locator("#secret-key").fill("fixture");
  await advanced.click();
  const request = page.waitForRequest(r => r.method() === "POST" && r.url().endsWith("/rules"));
  await save.click();
  await request;
  assert(await input.isDisabled());
  releaseRule();
  await page.getByText(/creating its rule failed/).waitFor();
  assert(await input.isDisabled());
  assert.equal(await input.inputValue(), destinations.join("\n"));
  for (const host of destinations) assert(await summary.getByText(host, { exact: true }).isVisible());
  await save.click();
  await page.getByText(/adding it to access bundle "Readers" failed/).waitFor();
  const joined = page.waitForResponse(r => r.request().method() === "PATCH" && r.url().endsWith("/bundles/b"));
  await save.click();
  await joined;
  await page.getByText("Example is ready").waitFor();
  assert.equal(credentialPosts, 1);
  assert.equal(rulePosts, 2);
  assert.equal(bundlePatches, 2);
  template.host_override.required = true;
  await page.goto(origin + "/#/add-service/example?vault=v&bundle=b");
  await page.reload();
  await input.waitFor();
  await summary.getByText("choose destination hosts").waitFor();
  assert.equal(await summary.getByText("default.example.com").count(), 0);
  await page.locator("#secret-key").fill("fixture");
  await input.fill("\u0085");
  assert(await save.isDisabled());
  await page.getByText("Enter at least one destination host.").waitFor();
  await summary.getByText("choose destination hosts").waitFor();
  await input.fill(destinations[0]);
  assert(await save.isEnabled());
  await summary.getByText(destinations[0], { exact: true }).waitFor();
  await input.fill("");
  await summary.getByText("choose destination hosts").waitFor();
  assert.equal(await summary.getByText("default.example.com").count(), 0);
  template.host_override = { allowed: false, required: false, label: "" };
  template.hosts = Array.from({ length: 9 }, (_, i) => `fixed-${i}.example.com`);
  await page.reload();
  await summary.getByRole("button", { name: "View all 9 destinations" }).click();
  assert.equal(await allHosts.inputValue(), template.hosts.join("\n"));
  console.log("Multi-host validation, saved destinations and bundle retry passed.");
} finally {
  await browser.close();
}
