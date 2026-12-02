// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// How a service's credential test went, in words a person acts on, and
// the short checklist from "service added" to "an agent is using it".

import type { CredentialTest, NodeInfo, Substitution } from "./api";
import { signedInRunCommand } from "./bundleConnect";
import { bundleFormHref } from "./bundleForm";
import { proxyAttention } from "./proxyHealth";

export type TestTone = "success" | "warning" | "neutral";

/** `api.example.com:443` reads as `api.example.com`. */
function host(test: CredentialTest): string {
  const h = test.host ?? "the service";
  return h.endsWith(":443") ? h.slice(0, -4) : h;
}

/** The headline for a test, naming the host and status where there is one. */
export function testTitle(test: CredentialTest): string {
  switch (test.outcome) {
    case "accepted":
      return `${host(test)} accepted the credential`;
    case "rejected":
      return `${host(test)} rejected the credential (${test.status ?? "?"})`;
    case "unexpected_status":
      return `${host(test)} answered ${test.status ?? "?"}`;
    case "unreachable":
      return `Couldn't reach ${host(test)}`;
    case "blocked":
      return `${host(test)} is blocked by the egress policy`;
    case "timed_out":
      return `${host(test)} didn't answer in time`;
    case "no_probe":
      return "Can't be tested";
    case "unavailable":
      return "Tests are off on this server";
    case "rate_limited":
      return "Not tested: too many tests";
    case "error":
      return "The test could not be completed";
  }
}

/** What the person should do, when the detail alone does not say it. */
export function testAdvice(test: CredentialTest): string {
  switch (test.outcome) {
    case "accepted":
      return `${test.method ?? "GET"} ${test.path ?? "/"} answered ${test.status ?? "2xx"}.`;
    case "rejected":
      return "The key is wrong, expired or missing the scopes this request needs. Replace it, then test again.";
    case "unexpected_status":
      return "That says neither that the key works nor that it doesn't. Test again later.";
    case "unreachable":
    case "timed_out":
      return test.detail;
    case "blocked":
      return "Its address is private. Allow the range under Settings → Private addresses, then test again.";
    case "no_probe": {
      // The server says why: none defined, or one it may not send.
      const why = test.detail.replace(/^not tested:\s*/i, "");
      if (/^no test request defined\b/i.test(why)) return NO_PROBE;
      return sentence(why) ?? NO_PROBE;
    }
    case "unavailable":
      return "This server makes no outbound test requests.";
    case "rate_limited":
      return test.detail;
    case "error":
      return `${sentence(test.detail) ?? "An error stopped it."} Test again.`;
  }
}

const NO_PROBE = "No test request is defined for this service, so its key can't be checked from here.";

/** `text` as a sentence, or null when there is none. */
function sentence(text: string): string | null {
  const t = text.trim();
  if (!t) return null;
  const s = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

/** Whether a request was sent: "tested just now" is false otherwise. */
export function testRan(test: CredentialTest): boolean {
  return !(test.outcome === "no_probe" || test.outcome === "unavailable" || test.outcome === "rate_limited");
}

/**
 * Why a service can't be tested before anyone presses Test, if that is
 * known. Only for an imported template: the server gives a built-in one
 * stored without a test request the catalogue's request for the same id
 * and version, which the console can't see, so there it asks the server.
 */
export function untestableReason(
  stored: { source: "builtin" | "imported"; template: { validation?: unknown } } | undefined,
): string | undefined {
  return stored?.source === "imported" && !stored.template.validation ? NO_PROBE : undefined;
}

export function testTone(test: CredentialTest): TestTone {
  if (test.outcome === "accepted") return "success";
  if (test.outcome === "no_probe" || test.outcome === "unavailable") return "neutral";
  return "warning";
}

/** Whether testing again could give another answer. */
export function canRetest(test: CredentialTest | null | undefined): boolean {
  return !test || !(test.outcome === "no_probe" || test.outcome === "unavailable");
}

/** The page that fixes what the test found, if one does. */
export function testFix(
  test: CredentialTest,
  serviceHref: string,
): { label: string; href: string } | null {
  if (test.outcome === "rejected") return { label: "Replace the secret", href: serviceHref };
  if (test.outcome === "blocked") return { label: "Open Settings", href: "#/settings" };
  return null;
}

/** The edits on a service's page that change what a test sends, and so
 *  clear its result on the server: the secret and the custom headers. The
 *  placeholders apply to agents' requests, not to the test request. */
export function editChangesTest(editing: "secret" | "headers" | "placeholders" | null): boolean {
  return editing === "secret" || editing === "headers";
}

/**
 * The test to show for a service: a fresh one from this page, else the one
 * kept with the service, unless that came with the service's metadata as it
 * was before this page changed what the test sends (`staleRevision`, the
 * metadata's `updated_at` then). The server bumps `updated_at` on that
 * change and keeps a result only for what is still sent, so metadata read
 * afterwards is trusted as is; no browser clock is compared with the server's.
 */
export function shownTest(
  fresh: CredentialTest | null,
  meta: { last_test?: CredentialTest | null; updated_at: string } | undefined,
  staleRevision: string | null,
): CredentialTest | null {
  if (fresh) return fresh;
  if (!meta?.last_test || meta.updated_at === staleRevision) return null;
  return meta.last_test;
}

/**
 * What the page shows for a service that can never be tested (`untestable`,
 * from `untestableReason`) when it holds no result, as after a secret or
 * header edit cleared it: the same "can't be tested" answer the server
 * would give, so the page keeps saying why Test is unavailable. It never
 * ran, so it carries no time.
 */
export function testOrUntestable(shown: CredentialTest | null, untestable: string | undefined): CredentialTest | null {
  if (shown || !untestable) return shown;
  return {
    outcome: "no_probe",
    ok: false,
    host: null,
    method: null,
    path: null,
    status: null,
    detail: "not tested: no test request defined for this service",
    tested_at: "",
    tested_by: "",
  };
}

export function serviceHref(vaultId: string, credentialId: string): string {
  return `#/vaults/${vaultId}/services/${credentialId}`;
}

// ----- next steps ------------------------------------------------------------

export type StepState = "done" | "pending" | "unknown";

export interface Step {
  id: "tested" | "bundle" | "proxy" | "use";
  label: string;
  state: StepState;
  detail: string;
  /** Where the person fixes it. */
  action?: { label: string; href: string };
}

export interface StepFacts {
  vaultId: string;
  vaultName: string;
  credentialId: string;
  test: CredentialTest | null | undefined;
  /** The bundles holding the service's rule. */
  bundles: readonly { id: string; name: string }[];
  /**
   * The proxies: undefined while loading, "hidden" when this person may not
   * see them (they are an admin's), "error" when the list did not load.
   */
  proxies: readonly NodeInfo[] | "hidden" | "error" | undefined;
  now: Date;
}

export function nextSteps(f: StepFacts): Step[] {
  const service = serviceHref(f.vaultId, f.credentialId);
  const steps: Step[] = [];
  const t = f.test;
  steps.push(
    !t
      ? { id: "tested", label: "Credential tested", state: "pending", detail: "Not tested yet", action: { label: "Test it", href: service } }
      : t.outcome === "accepted"
        ? { id: "tested", label: "Credential tested", state: "done", detail: testTitle(t) }
        : {
            id: "tested",
            label: "Credential tested",
            state: "pending",
            detail: testTitle(t),
            action: testFix(t, service) ?? (canRetest(t) ? { label: "Test again", href: service } : undefined),
          },
  );
  const [first] = f.bundles;
  steps.push(
    first
      ? {
          id: "bundle",
          label: "In an access bundle",
          state: "done",
          detail: f.bundles.map((b) => b.name).join(", "),
        }
      : {
          id: "bundle",
          label: "In an access bundle",
          state: "pending",
          detail: "Agents start from a bundle",
          action: {
            label: "Add to a bundle",
            href: bundleFormHref({ vault: f.vaultId, back: `vaults/${f.vaultId}/bundles` }),
          },
        },
  );
  if (f.proxies === undefined) {
    steps.push({ id: "proxy", label: "Proxy connected", state: "unknown", detail: "Checking…" });
  } else if (f.proxies === "error") {
    steps.push({
      id: "proxy",
      label: "Proxy connected",
      state: "unknown",
      detail: "Couldn't load the proxies",
      action: { label: "Open Proxies", href: "#/proxies" },
    });
  } else if (f.proxies === "hidden") {
    steps.push({
      id: "proxy",
      label: "Proxy connected",
      state: "unknown",
      detail: "Only an admin can see proxies; tokenless status checks this machine's",
    });
  } else {
    const attention = proxyAttention([...f.proxies], f.now);
    const live = f.proxies.filter((n) => !n.revoked_at).length;
    steps.push(
      attention.level === "ok" || attention.kind === "some_down"
        ? { id: "proxy", label: "Proxy connected", state: "done", detail: `${live} enrolled, serving agents` }
        : attention.kind === "none_enrolled"
          ? {
              id: "proxy",
              label: "Proxy connected",
              state: "pending",
              detail: "No proxy enrolled",
              action: { label: "Add a proxy", href: "#/proxies" },
            }
          : {
              id: "proxy",
              label: "Proxy connected",
              state: "pending",
              detail: "Enrolled, but none is connected",
              action: { label: "Open Proxies", href: "#/proxies" },
            },
    );
  }
  // A test only tells: an untested key can still be used. An agent needs
  // the bundle and a proxy.
  const ready = steps.filter((s) => s.id !== "tested").every((s) => s.state === "done");
  steps.push({
    id: "use",
    label: "Start an agent behind it",
    state: "pending",
    detail: first ? (ready ? "Ready" : "Once the steps above are done") : "Once it is in an access bundle",
    action: first ? { label: "Run an agent", href: `#/bundles/${first.id}/connect` } : undefined,
  });
  return steps;
}

/** `tokenless run --vault … --bundle … -- <command>`, filled in. */
export function runCommand(vaultName: string, bundleName: string, command = "<command>"): string {
  return signedInRunCommand(bundleName, command, vaultName);
}

/**
 * What to give a tool that will not start without the key: the
 * placeholder when the service has one, else any dummy value.
 */
export function keyHint(variable: string | null | undefined, substitutions: readonly Substitution[]): string | null {
  const exported = substitutions.find((s) => s.env);
  if (exported) return `${exported.env} is set to ${exported.placeholder} for you; the proxy swaps in the key.`;
  const [placeholder] = substitutions;
  if (placeholder) return `Send ${placeholder.placeholder} where the key goes; the proxy swaps in the key.`;
  if (variable)
    return `A tool that insists on ${variable} gets any dummy value (${variable}=tokenless); the proxy puts the key in.`;
  return null;
}
