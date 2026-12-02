// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// One service (a credential and how it is sent): what it reaches, the rules
// and bundles that let agents use it, and everything that changes it.

import { useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { AlertTriangle, FlaskConical, KeyRound, Pencil, RefreshCw, Trash2 } from "lucide-react";
import {
  ApiError,
  del,
  get,
  post,
  put,
  type AccessBundle,
  type CredentialMeta,
  type CredentialValidation,
  type CustomHeader,
  type Page,
  type Rule,
  type ServiceTemplate,
  type StoredTemplate,
  type Substitution,
  type Vault,
} from "../api";
import { can, isInstanceAdmin, type Me } from "../access";
import { serviceHistoryPhrase } from "../audit";
import { useBreadcrumbs } from "../breadcrumbs";
import { KIND_LABEL, targetHosts } from "../catalog";
import { useAction, useLoad } from "../hooks";
import {
  ConfirmDialog,
  DialogActions,
  Empty,
  ErrorBanner,
  Exact,
  Field,
  FormDialog,
  Mono,
  Panel,
  Relative,
  RowMenu,
  Section,
  Status,
  Tags,
  useConfirm,
} from "../components/common";
import { ServiceLogo } from "../components/ServiceLogo";
import { TestResult } from "../components/ServiceTest";
import { editChangesTest, serviceHref, shownTest as testToShow, testOrUntestable, untestableReason } from "../serviceTest";
import { DetailLayout, Fact, FactList } from "../components/layout";
import {
  EMPTY_SECRET,
  initialSecrets,
  injectedHeaders,
  SecretFieldInput,
  secretValues,
  useVariableKeys,
} from "../components/ServiceForm";
import { SubstitutionsEditor, substitutionProblem } from "../components/SubstitutionsEditor";
import { CustomHeadersEditor, referencedKeys } from "../components/VariableInput";
import { Alert, AlertDescription, AlertTitle } from "../components/ui/alert";
import { Button } from "../components/ui/button-components";
import { Input } from "../components/ui/input";
import { PageContainer, PageHeader } from "../components/ui/page-header";
import { Skeleton } from "../components/ui/skeleton";
import { useActorNames } from "./Audit";
import { RequestLog } from "./RequestLog";
import { SecretSummary, templateOf } from "./Services";
import { expiryInDays, expiryShown, expiryToSend, MAX_SECRET_DAYS, secretExpired } from "../secretExpiry";

type Editing = "secret" | "headers" | "placeholders" | null;

const ADMIN_ONLY = "Only the vault's admins can change services";

export function ServiceDetail({ vaultId, credentialId, user }: { vaultId: string; credentialId: string; user: Me }) {
  // Changing a service is for the vault's admins; variables are the instance's.
  const isAdmin = can(user, vaultId, "manage");
  // A service that does not exist (or no longer does) loads as null, not as an error.
  const cred = useLoad(
    () =>
      get<CredentialMeta>(`/credentials/${credentialId}`).catch((e: unknown) => {
        if (e instanceof ApiError && e.problem.status === 404) return null;
        throw e;
      }),
    [credentialId],
  );
  const vault = useLoad(() => get<Vault>(`/vaults/${vaultId}`), [vaultId]);
  const templates = useLoad(() => get<StoredTemplate[]>("/templates"), []);
  const rules = useLoad(() => get<Page<Rule>>(`/vaults/${vaultId}/rules?page_size=100`), [vaultId]);
  const bundles = useLoad(() => get<Page<AccessBundle>>(`/vaults/${vaultId}/bundles?page_size=100`), [vaultId]);
  const variables = useVariableKeys(isInstanceAdmin(user));
  const [editing, setEditing] = useState<Editing>(null);
  const [result, setResult] = useState<CredentialValidation | null>(null);
  // The metadata's `updated_at` from before this page changed what a test
  // sends: its kept result is about the old secret or headers, even while
  // the reload still shows it.
  const [staleRevision, setStaleRevision] = useState<string | null>(null);
  // Moves on every such change, so a test that started before it does not
  // show its result afterwards.
  const inputs = useRef(0);
  const confirm = useConfirm<CredentialMeta>();
  const action = useAction();
  const names = useActorNames(user);

  // Ignore what is still loaded for another service while this one loads.
  const c = cred.data && cred.data.id === credentialId ? cred.data : undefined;
  const missing = cred.data === null && !cred.loading;
  const vaultHref = `#/vaults/${vaultId}/credentials`;
  useBreadcrumbs([
    { label: "Vaults", href: "#/vaults" },
    { label: vault.data?.name ?? null, href: vaultHref },
    { label: c?.name ?? (cred.error || missing ? "Service" : null) },
  ]);

  const template = c ? templateOf(templates.data ?? [], c) : undefined;
  const usedBy = (rules.data?.items ?? []).filter((r) => r.credential_id === credentialId);
  const ruleIds = new Set(usedBy.map((r) => r.id));
  const inBundles = (bundles.data?.items ?? []).filter((b) => b.rule_ids.some((id) => ruleIds.has(id)));
  const serviceName = c?.name ?? "";
  const logRules = useMemo(
    () =>
      new Map(
        (rules.data?.items ?? [])
          .filter((r) => r.credential_id === credentialId)
          .map((r) => [r.id, { credential: serviceName, rule: r.name }]),
      ),
    [rules.data, credentialId, serviceName],
  );

  const test = async (target: CredentialMeta) => {
    setResult(null);
    const started = inputs.current;
    const r = await action.run(() => post<CredentialValidation>(`/credentials/${target.id}/validate`));
    // Tested with what was sent before an edit made here: the server did
    // not keep it, and neither does the page.
    if (r && started === inputs.current) {
      setResult(r);
      cred.reload();
    }
  };

  const remove = async (target: CredentialMeta) => {
    const deleted = await action.run(async () => {
      await del(`/credentials/${target.id}`);
      return true;
    });
    confirm.close();
    if (deleted) window.location.hash = vaultHref;
  };

  const done = () => {
    if (editChangesTest(editing)) {
      // The server cleared the test; an earlier result no longer applies.
      inputs.current += 1;
      setResult(null);
      setStaleRevision(c?.updated_at ?? null);
    }
    setEditing(null);
    cred.reload();
  };

  // An imported template without a test request can never be tested: say
  // so on the button rather than let it run and answer "can't be tested".
  const untestable = untestableReason(
    c && templates.data?.find((t) => t.template.id === c.template_id && t.template.version === c.template_version),
  );
  const canTest = isAdmin && !untestable;
  const testReason = !isAdmin ? ADMIN_ONLY : untestable;
  // A fresh result, else the last one kept with the service, unless it
  // came with the metadata from before an edit made here.
  // An untestable service with no result (an edit cleared it) still says
  // why, since Test is disabled and cannot fetch the explanation.
  const shownTest = testOrUntestable(testToShow(result, c, staleRevision), untestable);

  return (
    <PageContainer>
      <PageHeader
        title={
          c ? (
            <span className="flex min-w-0 items-center gap-3">
              <ServiceLogo template={template ?? { id: c.template_id, kind: "http" }} size="sm" />
              <span className="min-w-0 [overflow-wrap:anywhere]">{c.name}</span>
            </span>
          ) : cred.error || missing ? (
            "Service"
          ) : (
            <Skeleton className="h-8 w-48" />
          )
        }
        description={c ? `${template?.name ?? c.template_id} · v${c.template_version}` : undefined}
        actions={
          c && (
            <>
              <Button
                type="button"
                variant="outline"
                onClick={() => void test(c)}
                disabled={!canTest || action.busy}
                title={testReason}
              >
                <FlaskConical />
                Test
              </Button>
              <Button
                type="button"
                variant="outline"
                onClick={() => setEditing("secret")}
                disabled={!isAdmin}
                title={isAdmin ? undefined : ADMIN_ONLY}
              >
                <RefreshCw />
                Replace secret
              </Button>
              <RowMenu
                label={c.name}
                items={[
                  {
                    label: "Delete service",
                    icon: Trash2,
                    onSelect: () => confirm.ask(c),
                    disabled: !isAdmin,
                    reason: ADMIN_ONLY,
                    destructive: true,
                  },
                ]}
              />
            </>
          )
        }
      />
      <ErrorBanner error={cred.error ?? action.error ?? templates.error ?? rules.error ?? bundles.error ?? variables.error} />
      {c && shownTest && (
        <TestResult
          test={shownTest}
          serviceHref={serviceHref(vaultId, c.id)}
          showWhen={!result}
          onReplaceKey={isAdmin ? () => setEditing("secret") : undefined}
        />
      )}
      {missing ? (
        <Panel>
          <Empty
            icon={KeyRound}
            title="This service doesn't exist"
            description="It may have been deleted, or the link is wrong."
            action={
              <Button type="button" variant="outline" size="sm" asChild>
                <a href={vaultHref}>Back to the vault</a>
              </Button>
            }
          />
        </Panel>
      ) : !c ? (
        !cred.error && <Skeleton className="h-64 w-full rounded-lg" />
      ) : (
        <>
          {secretExpired(c.not_after, new Date()) && (
            <Alert variant="warning">
              <AlertTriangle className="size-4" />
              <AlertTitle>The secret expired</AlertTitle>
              <AlertDescription>
                The proxy refuses requests to this service until the secret is replaced.{" "}
                {isAdmin && (
                  <button
                    type="button"
                    className="font-medium underline underline-offset-4"
                    onClick={() => setEditing("secret")}
                  >
                    Replace secret
                  </button>
                )}
              </AlertDescription>
            </Alert>
          )}
          {rules.data && usedBy.length === 0 && (
            <Alert variant="warning">
              <AlertTriangle className="size-4" />
              <AlertTitle>No rule uses this service</AlertTitle>
              <AlertDescription>
                Agents can't use it until a rule allows it.{" "}
                <a href={`#/vaults/${vaultId}/rules`} className="font-medium underline underline-offset-4">
                  Add a rule
                </a>
              </AlertDescription>
            </Alert>
          )}
          <DetailLayout
            facts={
              <FactList>
                <Fact label="Type">{KIND_LABEL[template?.kind ?? "http"]}</Fact>
                <Fact label="Hosts">
                  <Tags values={targetHosts(template, c.host_override)} />
                </Fact>
                <Fact label="Secret">
                  <SecretSummary credential={c} />
                </Fact>
                {c.not_after && (
                  <Fact label="Expires">
                    <Exact at={c.not_after} />
                  </Fact>
                )}
                <Fact label="Created">
                  <Exact at={c.created_at} />
                </Fact>
                <Fact label="Updated">
                  <Relative at={c.updated_at} />
                </Fact>
              </FactList>
            }
          >
            <Section
              title="Rules"
              actions={
                <Button type="button" variant="outline" size="sm" asChild>
                  <a href={`#/vaults/${vaultId}/rules`}>Manage rules</a>
                </Button>
              }
            >
              <ItemList empty="No rule uses this service.">
                {usedBy.map((r) => (
                  <li key={r.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3 text-sm">
                    <span className="font-medium">{r.name}</span>
                    <Tags values={r.allow.hosts} />
                    {!r.enabled && <Status tone="neutral">Disabled</Status>}
                  </li>
                ))}
              </ItemList>
            </Section>
            <Section title="Access bundles">
              <ItemList empty="Not in any access bundle.">
                {inBundles.map((b) => (
                  <li key={b.id}>
                    <a href={`#/bundles/${b.id}`} className="block px-4 py-3 text-sm font-medium hover:bg-muted/50">
                      {b.name}
                    </a>
                  </li>
                ))}
              </ItemList>
            </Section>
            <Section
              title="Custom headers"
              actions={<EditButton onClick={() => setEditing("headers")} isAdmin={isAdmin} />}
            >
              <ItemList empty="No custom headers.">
                {c.custom_headers.map((h) => (
                  <li key={h.name} className="flex flex-wrap items-baseline gap-x-2 px-4 py-3 text-sm">
                    <span className="font-medium">{h.name}</span>
                    <Mono>{h.value}</Mono>
                  </li>
                ))}
              </ItemList>
            </Section>
            <Section
              title="Placeholders"
              actions={<EditButton onClick={() => setEditing("placeholders")} isAdmin={isAdmin} />}
            >
              <ItemList empty="No placeholders.">
                {c.substitutions.map((s) => (
                  <li key={s.placeholder} className="flex flex-wrap items-baseline gap-x-2 gap-y-1 px-4 py-3 text-sm">
                    <Mono>{s.placeholder}</Mono>
                    <span className="text-muted-foreground">becomes {s.field}</span>
                    {s.env && <span className="text-muted-foreground">· sets {s.env}</span>}
                  </li>
                ))}
              </ItemList>
            </Section>
            <RequestLog
              query={`vault_id=${vaultId}&credential_id=${credentialId}`}
              deps={[c.updated_at]}
              names={names}
              rules={logRules}
              phrase={serviceHistoryPhrase}
              empty="Requests that use this service appear here a few seconds after a proxy handles them."
              showSession
            />
          </DetailLayout>
        </>
      )}
      <FormDialog
        open={editing === "secret"}
        onOpenChange={(o) => {
          if (!o) setEditing(null);
        }}
        title="Replace secret"
        description="The new value takes effect on the proxies at their next policy refresh. The old value cannot be recovered."
      >
        {c && editing === "secret" && (
          <RotateForm
            credential={c}
            template={template}
            variables={variables.data ?? []}
            onCancel={() => setEditing(null)}
            onDone={done}
          />
        )}
      </FormDialog>
      <FormDialog
        open={editing === "headers"}
        onOpenChange={(o) => {
          if (!o) setEditing(null);
        }}
        wide
        title="Custom headers"
        description="Sent with every request this credential is injected into. Reference a variable with {{NAME}} to keep a value secret."
      >
        {c && editing === "headers" && (
          <HeadersForm
            credential={c}
            template={template}
            variables={variables.data ?? []}
            onCancel={() => setEditing(null)}
            onDone={done}
          />
        )}
      </FormDialog>
      <FormDialog
        open={editing === "placeholders"}
        onOpenChange={(o) => {
          if (!o) setEditing(null);
        }}
        wide
        title="Placeholders"
        description="The agent sends the placeholder; the proxy swaps in the secret on its way to this service's hosts, and nowhere else."
      >
        {c && editing === "placeholders" && (
          <PlaceholdersForm credential={c} onCancel={() => setEditing(null)} onDone={done} />
        )}
      </FormDialog>
      <ConfirmDialog
        open={confirm.open}
        onOpenChange={confirm.onOpenChange}
        title={`Delete service "${confirm.target?.name ?? ""}"?`}
        description="The secret is destroyed. Rules that use this service must be deleted first."
        confirmLabel="Delete service"
        busy={action.busy}
        onConfirm={() => {
          if (confirm.target) void remove(confirm.target);
        }}
      />
    </PageContainer>
  );
}

function EditButton({ onClick, isAdmin }: { onClick: () => void; isAdmin: boolean }) {
  return (
    <Button type="button" variant="outline" size="sm" onClick={onClick} disabled={!isAdmin} title={isAdmin ? undefined : ADMIN_ONLY}>
      <Pencil />
      Edit
    </Button>
  );
}

/** A bordered list, or one muted line when it has nothing in it. */
function ItemList({ empty, children }: { empty: string; children: ReactNode[] }) {
  if (children.length === 0) return <p className="text-sm text-muted-foreground">{empty}</p>;
  return (
    <Panel>
      <ul role="list" className="divide-y">
        {children}
      </ul>
    </Panel>
  );
}

function RotateForm({
  credential,
  template,
  variables,
  onCancel,
  onDone,
}: {
  credential: CredentialMeta;
  template: ServiceTemplate | undefined;
  variables: string[];
  onCancel: () => void;
  onDone: () => void;
}) {
  const fields =
    template?.credential_fields ??
    credential.field_names.map((n) => ({ name: n, label: n, required: true, description: "" }));
  const [secrets, setSecrets] = useState(() => initialSecrets(fields, [], null));
  // In N days, as API keys take it, or an exact date for a secret whose
  // upstream deadline is known to the minute.
  const [expiryMode, setExpiryMode] = useState<"days" | "date">("days");
  const [days, setDays] = useState("");
  const [expires, setExpires] = useState("");
  const expiryAt = (now: Date) => (expiryMode === "days" ? expiryInDays(days, now) : expiryToSend(expires, now));
  // A date can pass while the dialog is open: what submitting found wrong
  // is shown until the field changes.
  const [submitProblem, setSubmitProblem] = useState<string | undefined>();
  const typed = expiryAt(new Date());
  const expiry = expiryShown(typed, submitProblem);
  const action = useAction();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    // Counted from when it is sent, not from when the form last rendered.
    const deadline = expiryAt(new Date());
    if (deadline.problem) {
      setSubmitProblem(deadline.problem);
      return;
    }
    const ok = await action.run(() =>
      put<CredentialMeta>(`/credentials/${credential.id}/secret`, {
        fields: secretValues(secrets),
        not_after: deadline.value ?? null,
      }),
    );
    setSecrets(initialSecrets(fields, [], null));
    if (ok) onDone();
  };
  return (
    <form className="space-y-4" onSubmit={submit} autoComplete="off">
      <ErrorBanner error={action.error} />
      {fields.map((f) => (
        <SecretFieldInput
          key={f.name}
          field={f}
          input={secrets[f.name] ?? EMPTY_SECRET}
          onChange={(input) => setSecrets({ ...secrets, [f.name]: input })}
          variables={variables}
          labelPrefix="New "
        />
      ))}
      <Field
        label={
          <span>
            {expiryMode === "days" ? "Expires in (days)" : "Expires"}
            <span className="font-normal text-muted-foreground"> (optional)</span>
          </span>
        }
        labelAction={
          <button
            type="button"
            onClick={() => {
              setExpiryMode(expiryMode === "days" ? "date" : "days");
              setSubmitProblem(undefined);
            }}
            className="text-xs font-normal text-muted-foreground hover:text-foreground"
          >
            {expiryMode === "days" ? "Pick a date instead" : "Enter days instead"}
          </button>
        }
        htmlFor="rotate-expires"
        hint={
          expiry.value ? (
            <>
              Expires <Exact at={expiry.value} />. The proxy stops sending it then.
            </>
          ) : (
            "When the new secret stops working upstream. Leave it empty if it never does."
          )
        }
        error={expiry.problem}
        errorId="rotate-expires-error"
      >
        {expiryMode === "days" ? (
          <Input
            id="rotate-expires"
            type="number"
            inputMode="numeric"
            min={1}
            max={MAX_SECRET_DAYS}
            placeholder="90"
            className="md:w-40"
            value={days}
            onChange={(e) => {
              setDays(e.target.value);
              setSubmitProblem(undefined);
            }}
            aria-invalid={Boolean(expiry.problem)}
            aria-describedby={expiry.problem ? "rotate-expires-error" : undefined}
          />
        ) : (
          <Input
            id="rotate-expires"
            type="datetime-local"
            value={expires}
            onChange={(e) => {
              setExpires(e.target.value);
              setSubmitProblem(undefined);
            }}
            aria-invalid={Boolean(expiry.problem)}
            aria-describedby={expiry.problem ? "rotate-expires-error" : undefined}
          />
        )}
      </Field>
      <DialogActions>
        <Button type="button" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={action.busy || Boolean(expiry.problem)}>
          Replace secret
        </Button>
      </DialogActions>
    </form>
  );
}

function HeadersForm({
  credential,
  template,
  variables,
  onCancel,
  onDone,
}: {
  credential: CredentialMeta;
  template: ServiceTemplate | undefined;
  variables: string[];
  onCancel: () => void;
  onDone: () => void;
}) {
  const [headers, setHeaders] = useState<CustomHeader[]>(credential.custom_headers);
  const action = useAction();
  const unknown = [...new Set(headers.flatMap((h) => referencedKeys(h.value)))].filter((k) => !variables.includes(k));
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await action.run(() =>
      put<CredentialMeta>(`/credentials/${credential.id}/headers`, { custom_headers: headers }),
    );
    if (ok) onDone();
  };
  return (
    <form className="space-y-4" onSubmit={submit} autoComplete="off">
      <ErrorBanner error={action.error} />
      <CustomHeadersEditor
        headers={headers}
        onChange={setHeaders}
        variables={variables}
        reserved={injectedHeaders(template)}
      />
      {unknown.length > 0 && (
        <p className="text-xs text-destructive">
          Unknown variable{unknown.length === 1 ? "" : "s"}: {unknown.join(", ")}.{" "}
          <a href="#/variables" className="underline underline-offset-4">
            Create {unknown.length === 1 ? "it" : "them"} under Variables
          </a>
          .
        </p>
      )}
      <DialogActions>
        <Button type="button" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={action.busy || unknown.length > 0}>
          Save headers
        </Button>
      </DialogActions>
    </form>
  );
}

function PlaceholdersForm({
  credential,
  onCancel,
  onDone,
}: {
  credential: CredentialMeta;
  onCancel: () => void;
  onDone: () => void;
}) {
  const [substitutions, setSubstitutions] = useState<Substitution[]>(credential.substitutions);
  const action = useAction();
  const invalid = substitutions.some((s) => substitutionProblem(s, substitutions) !== null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ok = await action.run(() =>
      put<CredentialMeta>(`/credentials/${credential.id}/substitutions`, { substitutions }),
    );
    if (ok) onDone();
  };
  const example = substitutions[0];
  return (
    <form className="space-y-4" onSubmit={submit} autoComplete="off">
      <ErrorBanner error={action.error} />
      <SubstitutionsEditor
        substitutions={substitutions}
        onChange={setSubstitutions}
        fields={credential.field_names}
        templateId={credential.template_id}
      />
      {example && (
        <p className="text-xs text-muted-foreground">
          For example, the agent requests <Mono>{`?api_key=${example.placeholder}`}</Mono> and the API receives the real
          value.
          {example.env && (
            <>
              {" "}
              <Mono>tokenless run</Mono> also sets <Mono>{`${example.env}=${example.placeholder}`}</Mono> for
              the agent.
            </>
          )}
        </p>
      )}
      <DialogActions>
        <Button type="button" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" disabled={action.busy || invalid}>
          Save placeholders
        </Button>
      </DialogActions>
    </form>
  );
}
