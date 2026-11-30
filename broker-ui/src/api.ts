// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Typed client for /api/v1. Cookies carry the session; mutating requests
// add the CSRF token. A `step_up_required` problem on a change triggers
// the step-up prompt and the request is retried once; a read never prompts,
// since pages read in the background and nobody asked to confirm anything.

/** A person's role on the instance: admins run it, members work in the vaults they belong to. */
export type InstanceRole = "admin" | "member";
/** A role inside one vault. */
export type VaultRole = "admin" | "editor" | "viewer" | "runner";
/** What an API key may do in its vault. */
export type ApiKeyRole = "editor" | "viewer" | "runner";
export type Role = InstanceRole | VaultRole;

/** A role in one vault. */
export interface VaultGrant {
  vault_id: string;
  role: VaultRole;
}

/** Someone who works in a vault. */
export interface VaultMember {
  vault_id: string;
  user_id: string;
  username: string;
  role: VaultRole;
  /** Who added them or last set their role; `sso:<provider>` when their groups gave it. */
  added_by: string;
  added_at: string;
}

/** What a sign-in may do: everything the person may, or only start sessions. */
export type SignInScope = "full" | "launch";

export interface Problem {
  title: string;
  status: number;
  detail: string;
  code: string;
  retry_after_secs?: number;
}

export class ApiError extends Error {
  readonly problem: Problem;
  constructor(problem: Problem) {
    super(problem.detail);
    this.problem = problem;
  }
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface UserSummary {
  id: string;
  username: string;
  role: InstanceRole;
  created_at: string;
  disabled_at: string | null;
  totp_enrolled: boolean;
  /** Set for people who sign in with an identity provider. */
  sso_provider_id?: string | null;
}

export interface Invite {
  id: string;
  role: InstanceRole;
  /** The vaults accepting it makes the person a member of. */
  vaults: VaultGrant[];
  created_by: string;
  created_at: string;
  expires_at: string;
  accepted_at: string | null;
  accepted_by: string | null;
  revoked_at: string | null;
}

/** A vault an invitation gives a role in. */
export interface InvitedVault {
  vault_id: string;
  name: string;
  role: VaultRole;
}

export interface InviteInfo {
  role: InstanceRole;
  vaults: InvitedVault[];
  expires_at: string;
}

export interface SessionInfo {
  user: UserSummary;
  csrf_token: string;
  expires_at: string;
  step_up_at: string | null;
  /** The identity provider this person signs in with, if any. */
  sso?: SsoSignIn;
  scope: SignInScope;
  /** The vaults the person is a member of, with their role in each. */
  vaults: VaultGrant[];
}

export type PasswordSignIn = "everyone" | "admins_only";

export interface SignInSettings {
  password_sign_in: PasswordSignIn;
  /** A sign-in unused this long ends; `null` turns idle expiry off. */
  idle_timeout_secs: number | null;
}

export type SignInClient = "cli" | "browser" | "unknown";

/** A browser or CLI login holding someone's session; never its token. */
export interface SignIn {
  id: string;
  client: SignInClient;
  /** What signed in, for people: "Firefox on macOS". */
  device: string;
  user_agent: string | null;
  created_at: string;
  last_used_at: string;
  expires_at: string;
  /** The sign-in that asked. */
  current: boolean;
  scope: SignInScope;
}

export interface SignInsRevoked {
  revoked: number;
}

/** The product an identity provider is, read from its issuer; `openid` for any other. */
export type ProviderBrand = "keycloak" | "okta" | "microsoft" | "google" | "auth0" | "authentik" | "gitlab" | "openid";

export interface SignInProvider {
  slug: string;
  name: string;
  brand: ProviderBrand;
}

export interface SignInOptions {
  providers: SignInProvider[];
  password_sign_in: PasswordSignIn;
}

export interface SsoSignIn {
  provider_id: string;
  slug: string;
  name: string;
  brand: ProviderBrand;
}

export interface RoleMapping {
  group: string;
  role: InstanceRole;
  /** The vaults members of the group belong to, and with which role. */
  vaults: VaultGrant[];
}

export interface OidcProvider {
  id: string;
  slug: string;
  name: string;
  issuer: string;
  brand: ProviderBrand;
  client_id: string;
  has_client_secret: boolean;
  redirect_uri: string;
  scopes: string[];
  groups_claim: string;
  username_claim: string;
  role_mappings: RoleMapping[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

/** A provider to create or replace. The client secret is write-only. */
export interface OidcProviderInput {
  slug: string;
  name: string;
  issuer: string;
  client_id: string;
  client_secret?: string;
  clear_client_secret?: boolean;
  redirect_uri: string;
  scopes: string[];
  groups_claim: string;
  username_claim: string;
  role_mappings: RoleMapping[];
  enabled: boolean;
}

export type PayloadFormat = "json" | "ndjson";
export type AuditOutcome = "success" | "denied" | "failure";
export type DeliveryStatus = "up_to_date" | "sending" | "retrying" | "failing" | "paused";

/** Which audit events a destination receives. Empty lists match everything. */
export interface AuditFilter {
  action_prefixes: string[];
  outcomes: AuditOutcome[];
  vault_ids: string[];
}

/** A webhook the audit log is sent to. The auth header's value is never returned. */
export interface AuditDestination {
  id: string;
  name: string;
  url: string;
  format: PayloadFormat;
  auth_header_name: string | null;
  has_auth_header: boolean;
  filter: AuditFilter;
  paused: boolean;
  status: DeliveryStatus;
  /** Events written since the last one delivered, before filtering. */
  behind: number;
  last_success_at: string | null;
  last_attempt_at: string | null;
  failing_since: string | null;
  last_error: string | null;
  consecutive_failures: number;
  created_at: string;
  updated_at: string;
}

/** A destination's settings. The auth header's value is write-only. */
export interface AuditDestinationInput {
  name: string;
  url: string;
  format: PayloadFormat;
  auth_header_name?: string | null;
  auth_header_value?: string;
  clear_auth_header?: boolean;
  filter: AuditFilter;
}

export interface CreatedAuditDestination {
  destination: AuditDestination;
  /** Shown once: receivers verify each request's signature with it. */
  signing_secret: string;
}

export interface DeliveryTest {
  delivered: boolean;
  status: number | null;
  error: string | null;
}

export interface Vault {
  id: string;
  name: string;
  scope: string;
  created_at: string;
}

export interface CredentialField {
  name: string;
  label: string;
  description: string;
  required: boolean;
}

export type Injection =
  | { method: "bearer"; field: string }
  | { method: "basic"; username_field: string; password_field: string }
  | { method: "basic_token"; username: string; password_field: string }
  | { method: "header"; name: string; field: string; prefix?: string };

export type TemplateCategory =
  | "llm_providers"
  | "developer_tools"
  | "infrastructure"
  | "communication"
  | "monitoring"
  | "productivity"
  | "payments"
  | "commerce"
  | "search"
  | "custom";

export type ServiceKind = "http" | "mcp";

export interface CustomHeader {
  name: string;
  value: string;
}

export interface ServiceTemplate {
  id: string;
  version: number;
  name: string;
  description: string;
  category: TemplateCategory;
  kind: ServiceKind;
  logo?: string | null;
  popular?: boolean;
  aliases?: string[];
  suggested_variable?: string | null;
  default_headers?: CustomHeader[];
  hosts: string[];
  allow: { paths: string[]; methods: string[] };
  credential_fields: CredentialField[];
  injection: Injection;
  validation?: { method: string; path: string; expect_status: number[] };
  host_override: { allowed: boolean; required: boolean; label?: string };
  oauth?: { token_url: string; refresh_token_single_use: boolean; honour_expires_in: boolean };
}

export interface StoredTemplate {
  template: ServiceTemplate;
  yaml: string;
  source: "builtin" | "imported";
  status: "approved" | "pending_approval";
  imported_by: string | null;
  approved_by: string | null;
  created_at: string;
}

export type SubstitutionLocation = "path" | "query" | "header" | "body";

/** A placeholder the agent sends that the proxy swaps for a secret field. */
export interface Substitution {
  placeholder: string;
  field: string;
  env?: string;
  locations: SubstitutionLocation[];
}

export interface CredentialMeta {
  id: string;
  vault_id: string;
  name: string;
  template_id: string;
  template_version: number;
  host_override: string[];
  field_names: string[];
  custom_headers: CustomHeader[];
  variable_refs: string[];
  substitutions: Substitution[];
  /** When the secret stops working upstream, if it does. */
  not_after?: string | null;
  /** How the last test of the current secret went; null until tested. */
  last_test?: CredentialTest | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

/** What a credential test found; each calls for something different. */
export type TestOutcome =
  | "accepted"
  | "rejected"
  | "unexpected_status"
  | "unreachable"
  | "blocked"
  | "timed_out"
  | "no_probe"
  | "unavailable"
  | "rate_limited"
  | "error";

/** One test: status code, host and request line only, never a body. */
export interface CredentialTest {
  outcome: TestOutcome;
  ok: boolean;
  host: string | null;
  method: string | null;
  path: string | null;
  status: number | null;
  detail: string;
  retry_after_secs?: number | null;
  tested_at: string;
  tested_by: string;
}

/** `POST /vaults/{id}/credentials`: the new service and its first test. */
export interface AddedCredential extends CredentialMeta {
  test: CredentialTest;
}

export interface VariableUse {
  credential_id: string;
  credential_name: string;
  vault_id: string;
  vault_name: string;
}

/** A write-only secret. The value is never returned. */
export interface Variable {
  id: string;
  key: string;
  created_by: string;
  created_at: string;
  updated_by: string;
  updated_at: string;
  used_by: VariableUse[];
}

export interface Rule {
  id: string;
  vault_id: string;
  credential_id: string;
  name: string;
  /** `mcp_tools` absent: every tool; a list: only those tools/call names. */
  allow: { hosts: string[]; paths: string[]; methods: string[]; mcp_tools?: string[]; git?: { repositories: string[]; push: boolean } };
  enabled: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

/** A named list of a vault's rules that sessions are minted from. */
export interface AccessBundle {
  id: string;
  vault_id: string;
  name: string;
  description: string;
  rule_ids: string[];
  /** Requests each session started from it may make; `null` for no limit. */
  request_limit: number | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

/** A vault with what the vault list shows of it. */
export interface VaultOverview extends Vault {
  /** The first few services, in the vault's list order. */
  services: CredentialMeta[];
  service_count: number;
  live_sessions: number;
  /** When a proxy last added one of its credentials; null if never or not visible. */
  last_request_at: string | null;
  /** The person's role in it; null for an instance admin overseeing it. */
  my_role: VaultRole | null;
}

export interface ProxySession {
  id: string;
  vault_id: string;
  rule_ids: string[];
  /** The bundle it was minted from, as named at the time. */
  bundle: { id: string; name: string } | null;
  labels: Record<string, string>;
  request_limit: number | null;
  created_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

/** What `/sessions/self` reports about one service a session reaches. */
export interface DiscoveredService {
  rule_id: string;
  rule: string;
  credential: string;
  template_id: string;
  service: string;
  hosts: string[];
  /** Path patterns the rule allows, e.g. `/repos/**`. */
  paths: string[];
  /** Empty: any method. */
  methods: string[];
  enabled: boolean;
  grant_expires_at?: string;
  kind?: ServiceKind;
  mcp_path?: string;
}

export interface MintedSession {
  /** Returned once; the broker keeps only the session record. */
  token: string;
  session: ProxySession;
}

/** An API key that only starts sessions from one access bundle. */
export interface LauncherKey {
  id: string;
  name: string;
  prefix: string;
  vault_id: string;
  bundle_id: string;
  max_ttl_secs: number;
  request_limit?: number;
  node_id?: string;
  labels: Record<string, string>;
  created_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
}

export interface CreatedLauncherKey {
  /** Shown exactly once; only a hash is stored. */
  key: string;
  launcher_key: LauncherKey;
}

export interface RevokedLauncherKey {
  launcher_key: LauncherKey;
  sessions_revoked: number;
}

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  vault_id: string;
  role: ApiKeyRole;
  created_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  /** Set on a launcher key: it only starts sessions from this bundle. */
  launch?: { bundle_id: string } | null;
}

export interface NodeInfo {
  id: string;
  name: string;
  seal_public_key: string;
  cert_serial: string;
  cert_not_after: string;
  enrolled_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
}

export interface AuditEvent {
  id: string;
  at: string;
  actor: string;
  action: string;
  outcome: string;
  vault_id?: string;
  target?: string;
  detail: Record<string, string>;
}

export interface EgressPolicy {
  block_private: boolean;
  allow: string[];
}

export interface Settings {
  unmatched_host_policy: "passthrough" | "deny";
  egress: EgressPolicy;
  /** Tunnelled untouched even under "deny"; never given a credential. */
  passthrough_hosts: string[];
  /** The longest session anyone may mint. */
  max_session_ttl_secs: number;
  /** When a proxy cuts off a session that keeps being refused; `null` for never. */
  quarantine: QuarantinePolicy | null;
  /** How fast each session may send requests through a proxy; `null` for no limit. */
  rate_limit: RateLimit | null;
  /** Whether proxies redact the injected credential from the responses they carry back. */
  scrub_responses: boolean;
  /** The alert signals that can be tuned; a quarantine always raises one. */
  alerts: AlertSettings;
}

export interface RateLimit {
  per_sec: number;
  burst: number;
}

export interface RefusalThreshold {
  refusals: number;
  window_secs: number;
}

export interface AlertSettings {
  /** An alert for a session refused this often; `null` for never. */
  refusals: RefusalThreshold | null;
  /** An alert when a session is used through a second proxy. */
  new_proxy: boolean;
}

export type AlertKind = "quarantine" | "tripwire" | "refusals" | "new_proxy";

export type TripwireKind = "aws" | "github" | "openai" | "generic";

/** A decoy planted on an agent's machine. Its value is never returned after it is created. */
export interface Tripwire {
  id: string;
  vault_id: string;
  /** Where it is planted, such as the machine's name. */
  name: string;
  kind: TripwireKind;
  /** The decoy's first characters. */
  prefix: string;
  created_by: string;
  created_at: string;
  last_tripped_at: string | null;
}

export interface Plant {
  place: string;
  text: string;
}

/** Shown once: the decoy and how to plant it. */
export interface CreatedTripwire {
  tripwire: Tripwire;
  value: string;
  secret: string | null;
  plant: Plant[];
}

/** Something the proxies reported that someone should look at now. */
export interface Alert {
  id: string;
  kind: AlertKind;
  /** What happened, as a sentence. */
  summary: string;
  vault_id: string | null;
  session_id: string | null;
  node_id: string | null;
  detail: Record<string, string>;
  raised_at: string;
  acknowledged_at: string | null;
  /** An audit actor, such as `user:<id>`. */
  acknowledged_by: string | null;
}

export interface AlertSummary {
  open: number;
  /** The newest open alert. */
  latest: Alert | null;
  /** When each signal last fired; a signal that never did is left out. */
  last_raised: { kind: AlertKind; at: string }[];
}

export interface QuarantinePolicy {
  refusals: number;
  window_secs: number;
}

/** `POST /credentials/{id}/validate`: a test, beside the service it is of. */
export interface CredentialValidation extends CredentialTest {
  credential_id: string;
}

let csrfToken: string | null = null;
export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

type StepUpHandler = () => Promise<boolean>;
let stepUpHandler: StepUpHandler | null = null;
export function setStepUpHandler(handler: StepUpHandler | null): void {
  let challenge: Promise<boolean> | undefined;
  stepUpHandler = handler && (() => {
    challenge ??= handler().finally(() => { challenge = undefined; });
    return challenge;
  });
}

function toProblem(status: number, statusText: string, text: string): Problem {
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === "object" && "code" in parsed && "detail" in parsed) {
      return parsed as Problem;
    }
  } catch {
    // not JSON; fall through
  }
  return { title: statusText, status, detail: text || statusText, code: "http_error" };
}

export async function api<T>(method: string, path: string, body?: unknown, { retried, timeoutMs }: { retried?: boolean; timeoutMs?: number } = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (csrfToken && method !== "GET") headers["x-csrf-token"] = csrfToken;
  const response = await fetch(`/api/v1${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    signal: timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs),
    cache: "no-store",
  });
  const text = await response.text();
  if (!response.ok) {
    const problem = toProblem(response.status, response.statusText, text);
    if (problem.code === "step_up_required" && method !== "GET" && !retried && stepUpHandler) {
      if (await stepUpHandler()) return api<T>(method, path, body, { retried: true, timeoutMs });
    }
    throw new ApiError(problem);
  }
  if (response.status === 204 || text === "") return undefined as T;
  return JSON.parse(text) as T;
}

export const get = <T,>(path: string) => api<T>("GET", path);
export const post = <T,>(path: string, body: unknown = {}) => api<T>("POST", path, body);
export const put = <T,>(path: string, body: unknown) => api<T>("PUT", path, body);
export const patch = <T,>(path: string, body: unknown) => api<T>("PATCH", path, body);
export const del = (path: string) => api<void>("DELETE", path);

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return `${e.problem.title}: ${e.problem.detail}`;
  if (e instanceof Error) return e.message;
  return String(e);
}
