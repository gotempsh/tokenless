---
# SPDX-FileCopyrightText: 2026 tokenless contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
name: tokenless
description: Set up services in a Tokenless vault from the CLI, including multi-host and multi-field credentials handed directly to the broker in a private file. Use when adding services, connecting a machine to a team's tokenless server, running tools behind TOKENLESS_PROXY or troubleshooting broker and MCP access. Also use when TOKENLESS_PROXY is not set and a tool needs an API key or the user wants to move a key out of chat or a .env file.
---

# Working behind tokenless

You reach third-party APIs through tokenless, a credential broker: an HTTPS
proxy that adds the real credential to requests your session is allowed to
make.
**You never see, and never need, the secret itself.** Nobody can read a
stored secret back, not even an admin, so don't go looking for one.

You are behind the broker when `TOKENLESS_PROXY` is set. Then
`HTTPS_PROXY` points at a local session port and the broker's CA is
already trusted (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
`REQUESTS_CA_BUNDLE`, ...). Leave these variables alone. Unsetting or
overriding them only makes your requests fail. The proxy URL holds the
port's password: don't print it or copy it anywhere.

When `TOKENLESS_PROXY` isn't set, you aren't behind it yet: see section 6
whenever a key comes up.

## Add a service for the user

When asked to connect a service, do the setup yourself using the CLI on the
machine where the user can edit the handoff file. An existing broker and an
authorized management login are enough to add a service; a local proxy is
only needed to use it afterward. This workflow also applies when another
service in the same vault already works.

1. Run `tokenless status --json`. Use the requested broker, vault and
   bundle. If the broker was selected with `--server`, pass its URL to each
   broker command in this workflow. Inspect `tokenless vault list --json`, then
   `tokenless service list --vault <vault> --json` and
   `tokenless bundle list --vault <vault> --json`.
   For an existing service, the lists identify its credential and bundle.
   Check the service row’s `expires_at` against the current time before reuse.
   At or after that timestamp, report the credential as expired and needing
   rotation. Skip reuse for that service until its credential is renewed.
   A null expiry means no configured deadline.
   To verify the saved bundle configuration on CLIs with `api request`, read the bundle with
   `tokenless api request GET /bundles/<bundle-id>`, then read its rules
   with `tokenless api request GET /rules/<rule-id>`. Inspect every enabled rule
   in the bundle, including other credentials. For each requested host, port,
   method and path, identify the matching rules and the credential the proxy
   would send. For Git, include the request query, repository and operation:
   a matching Git-scoped rule ranks above ordinary prefixes. Among ordinary
   paths an exact match wins, followed by the longest matching prefix.
   If top matches send different credentials, the proxy returns 403 unless
   the request names one rule in a `Tokenless-Rule` header (section 2, "Two
   accounts on one service"). If the winner belongs to another service or
   metadata cannot resolve a tie, report the requested service’s access as
   unverified. Never read secrets to settle a tie.
   To connect a second account of a service that is already there, give it
   its own name (`--name "Personal GitHub"`) and an explicit
   `--secret-file` path, since the default path is per template. Put it in
   its own bundle when one job uses one account; put both in one bundle
   only when one agent must use both, and then tell the user requests have
   to name the rule (section 2).
   For MCP, check only the selected rule’s `allow.mcp_tools`: omission permits
   every tool and an empty list permits no tool calls. For example, an exact
   POST /mcp rule with an empty list refuses a call even when POST /* permits
   every tool. There is no fallback after a tool refusal. For Git, verify
   `allow.git.repositories` and `allow.git.push`; an omitted `git` scope adds
   no Git restriction. Check broader access on other matching requests too.
   On older CLIs, inspect the bundle and its rules in the console or report
   the scope as unverified. Reuse an existing credential without collecting
   its secret. Report any scope mismatch before changing access. If the
   management login is missing or stale, give the user `tokenless login --manage --server <broker-url> --sso <provider-slug>`
   for SSO or `tokenless login --manage --server <broker-url>` for a local
   password. Fill in the selected broker URL and configured provider in the
   command they run in their terminal.
   A permission denial requires the appropriate vault role.
2. Run `tokenless service templates <service-or-variable> --json`. Match
   the authentication scheme and inspect `fields`, `hosts` and
   `host_override.allowed` / `required`. Keep fixed provider destinations.
   For a custom service, repeat `--host` once per authorized destination
   (bare hostname and optional port). Overrides replace the defaults.
   Resolve an ambiguous destination or bundle before collecting a secret.
   Never infer an additional recipient from a redirect or a shared domain.
   Carry the requested access scope across the batch. Use `--read-only` for
   GET/HEAD access. If the CLI cannot express the requested restriction,
   stop before creating a broader rule.
3. Start one file handoff for each missing service only. Skip this step for
   existing services, including those that still need a rule or bundle change.
   For adds to the same bundle, finish one add and verify its membership
   before starting the next. Each add writes the bundle’s rule list.
   Keep the CLI process alive while the user edits the file. For example,
   for a read-only custom API:

   ```sh
   tokenless service add generic-bearer --name reports --vault work --bundle reporting --read-only --host api.example.com --host uploads.example.com --secret-file --json
   ```

   Tell the user the **actual path printed by the CLI**, the vault and the
   destinations. Ask them to enter the credential there and save. For Basic
   auth or other multi-field templates, fill every required named field in
   that same file. Keep the generated header intact. Never open, inspect,
   write, or copy its contents. Keep secrets out of chat, arguments,
   environment variables and logs. Use a fresh, explicit private path outside
   the project for unrelated handoffs using the same template. If custom hosts are required
   and the installed CLI lacks `--host`, report the version gap.
4. Wait for the add to finish. After the last add, read back the saved bundle
   and check all requested services and their rules together as in step 1
   (GET and HEAD for HTTP read-only access). Report this as configured for
   newly minted bundle sessions. Each session keeps the rule IDs it had at mint.
   For a running workload, run `tokenless session info --json` inside that
   workload. The session port caches this listing. It can still show a revoked
   session, including a supplied token, and even fresh broker discovery omits
   the remaining request budget. Use the listing to check grants. For each
   matching enabled rule, compare the current time with
   `grant_expires_at`. At or after that deadline, exclude the rule and repeat
   rule selection among the session’s remaining grants as in step 1. A broader
   rule or another credential may now win. If you cannot establish a matching
   grant’s deadline for the current session from discovery or its mint record,
   report effective access for that request as unverified.

   To report live access, use the outcome of an authorized request through
   that workload’s proxy for the requested operation. A success confirms that
   request at that time and may spend the last available request. A proxy
   rejection for revocation means the session is unusable. A proxy 429 for
   an exhausted request limit means the grant exists but the workload has
   no requests left. Without a live outcome, report the configured grant and
   leave workload access unverified. Avoid spending a limited request just
   to check access without the user’s authorization.

   If a new rule is missing and the launcher renews automatically, recheck
   after its next renewal. Use the original launch configuration for any
   authorized replacement session. Preserve the broker, identity, vault,
   bundle and launch restrictions, including the original `--request-limit`
   (e.g. `--request-limit 10`), TTL, absolute deadlines and bindings. A fresh
   session gets a fresh request counter. If the budget covers the whole task,
   carry forward only the remaining allowance. For a supplied token, use its
   original issuer to obtain an equivalently restricted replacement. If the
   constraints are unknown or the launcher cannot enforce them, leave the
   workload in place and report the missing access. Repeat the session check
   inside the replacement workload.
   If an older CLI omits the rule, verify it in the vault’s Rules view or report
   its scope as unverified. Check `test.outcome` and report `no_probe` as unverified upstream.
   On a timeout or partial save, inspect service and bundle metadata before
   retrying. If storage failed and the file was retained, use the exact
   printed path with the same broker, vault, template and destinations.
   A matching name or retained file alone cannot prove which secret was
   saved. If the prior write remains uncertain, report the uncertainty and
   stop. If the CLI reports the credential was saved but a later rule or
   bundle step failed, repair only that step within the user's permissions.
   Never blindly start a second add or ask for the token again.

## 1. See what you can reach

```sh
tokenless session info          # readable summary
tokenless session info --json   # for scripts
```

For each service it lists the hosts and the allowed methods and paths. Check
the grant deadline and rule selection as described in the onboarding steps.
A listed rule alone cannot establish live access.
Most services stop there. A service lists placeholders only when an admin
added some to it:

```text
Access bundle: code-review

GitHub — github
  hosts:   api.github.com, uploads.github.com
  allowed: GET,HEAD /*
  rule:    0192e6c4-7a1b-7c3e-9f00-2b4d6e8a1c35 (github)

OpenAI — openai
  hosts:   api.openai.com
  allowed: * /v1/*
  rule:    0192e6c4-7a1b-7c3e-9f00-5d7f9b1c3e57 (openai)
  cb://openai/token
    send __OPENAI_API_KEY__ in the header and the proxy puts the real value there (exported as OPENAI_API_KEY)
```

Check this before you call a service and before you tell the user that
something is impossible.

## 2. Make authenticated requests

You do nothing. Send the request to the real HTTPS URL without
credentials, and the proxy adds them:

```sh
curl https://api.github.com/user
```

When a tool will not start without a key:

- **The service lists a placeholder:** use it. Variables listed as
  "exported as" are already set to it, so SDKs and CLIs just work. For any
  other variable, set it yourself:

  ```sh
  OPENAI_API_KEY=__OPENAI_API_KEY__ python summarize.py
  ```

  The proxy replaces the placeholder only where the service says it looks
  (headers, query, path or body) and only on hosts in your session.

- **It lists none (the usual case):** give the tool any non-empty dummy
  value. The proxy removes the credential header the tool sends and puts
  the real one in its place:

  ```sh
  GITHUB_TOKEN=tokenless python triage.py
  ```

  If the service still answers 401 without `x-broker-error`, the tool sends
  the key somewhere the proxy doesn't replace it (a query parameter, the
  body, another header). Tell the user the service needs a placeholder,
  which an admin adds under Services → Placeholders.

A placeholder or a dummy value is worthless outside the proxy, so it is
fine to print or log either.

### Two accounts on one service

A session can hold two services on the same host, such as a work and a
personal GitHub. When both allow a request equally, the proxy refuses it
(403 `rules <a> and <b> in this session both allow ...`) rather than pick
one. Name the one to use with the `Tokenless-Rule` header, set to its
`rule:` id from `session info` (`services[].rule_id` with `--json`). Each
service has its own rule, so an account's API and Git services have
different ids: GitHub's API service covers `api.github.com` and
`uploads.github.com`, its Git service `github.com`.

```sh
curl -H "Tokenless-Rule: $PERSONAL_API_RULE" https://api.github.com/user
gh api -H "Tokenless-Rule: $PERSONAL_API_RULE" /user
git -c http.extraHeader="Tokenless-Rule: $PERSONAL_GIT_RULE" clone https://github.com/acme/widgets.git
```

- The request then uses that rule's credential, or is refused when that
  rule doesn't cover the host, method and path; the proxy never falls
  back to another service. It can only pick a rule your session already
  holds. On a host it intercepts, a proxy later than 0.11 removes the
  header before the request leaves; a host no rule covers can be
  tunnelled unread, and then gets the header unchanged.
- Proxies from tokenless 0.11 or earlier ignore the header and forward it
  to the service. Through one of them, tied requests are still refused,
  and a request that doesn't tie uses the most specific rule even when the
  header names another: a `GET /user` naming the work rule (`/*`) goes out
  with the personal rule's (`/user`) credential. The proxy's version isn't visible from inside a session, so
  when the user isn't sure every proxy is upgraded, ask for a bundle with
  one account instead.
- Pick the account the user asked for, by the service name `session info`
  shows. When it's unclear which one a task should use, ask; don't try
  one and then the other.
- A tool that can't send a header can't choose this way. Ask the user for
  a bundle with only that account, and run the tool behind it.
- Header names are case-insensitive. Without the header, requests that
  don't tie work as before.

Rules of thumb:

- Use `https://`. Credentials are never added to plain `http://` requests.
- Don't paste a real-looking key you found elsewhere. Use the placeholder
  from `session info`.
- Node's built-in `fetch` ignores `HTTPS_PROXY` unless `NODE_USE_ENV_PROXY=1`
  (Node 24+); `tokenless run` sets it. Other runtimes with their own
  network stack may also need their proxy settings pointed at
  `$HTTPS_PROXY`.

## 3. Fill environment variables by reference

People start scripts and agents with `tokenless exec`. It uses the
session in `TOKENLESS_SESSION_TOKEN` (or mints one from `--bundle`),
starts the command behind it, and fills variables by reference:

```sh
tokenless exec \
  GITHUB_TOKEN=cb://github/token \
  REGION=eu-west-1 \
  -- ./release.sh
```

- `cb://<service>/<field>` becomes that field's placeholder, never the
  secret. `<service>` is the service (credential), rule or template name;
  the field can be left out when the service has a single placeholder.
- A reference only resolves on a service that has a placeholder. On one
  without, the run stops with `'<service>' has no placeholder for ...; an
  admin adds one under Services → Placeholders`. Pass a dummy value instead
  (`GITHUB_TOKEN=tokenless`), as in section 2, or ask an admin to add one.
- Other values pass through unchanged, as with `env NAME=value`.
- `--env-file .env.broker` reads the same `NAME=value` lines from a file.
  It holds references, not secrets, so it can be committed:

  ```sh
  # .env.broker
  GITHUB_TOKEN=cb://github/token
  OPENAI_API_KEY=cb://openai/token
  ```

- A reference to a service or field that doesn't exist stops the run before
  the command starts, and the error lists the references the session does
  resolve.
- The command never inherits `TOKENLESS_API_KEY` or
  `TOKENLESS_SESSION_TOKEN` from the shell that started it.

`exec` and `run` are the same command. It needs a session token or a way
to mint one, and neither reaches the commands it starts, so you normally
can't run it from inside a session yourself. In that case, set the
variables to the placeholders as in section 2.

## 4. When the proxy says no

Answers from the proxy itself carry the header `x-broker-error: 1` and a
plain-text reason:

| Status | Meaning | What to do |
|---|---|---|
| 403 `no rule in this session allows <METHOD> <path> on <host>` | The host is brokered, but not for this method or path | Don't retry another way. Tell the user which access is missing (method, path, host) so they can widen the rule or the bundle |
| 403 `no rule in this session covers <host>` | The host isn't in your session and unmatched hosts are blocked | Ask the user to add the service to the bundle |
| 403 `rules <a> and <b> in this session both allow ...` | Two services in your session (two accounts, say) match this request equally | Name the one the user wants in `Tokenless-Rule`, as in section 2 |
| 403 `rule <id>, named in tokenless-rule, does not allow ...` | The rule you named doesn't cover this method or path | Check the id; don't switch to the other account without asking |
| 403 `tokenless-rule names rule <id>, which this session does not hold` | That id isn't one of your session's rules | Use an id from `tokenless session info --json` |
| 400 `tokenless-rule must be a rule id ...` or `send one tokenless-rule header ...` | The header is not one rule id | Send one header with one id |
| 403 `<host> resolves to <ip>, which is ...` | Egress to that address range is blocked | Ask an admin; don't work around it |
| 407 `proxy session rejected: ...` | The session expired or was revoked | Use the replacement-session procedure above to preserve the workload’s restrictions |
| 429 `session request limit of <n> reached` | The session has used all the requests it was minted with | Stop and tell the user; retrying won't help |
| 503 with `retry-after` | The node hasn't caught up with a new session yet | Retry after the given delay |
| 502 | The upstream service failed or couldn't be reached | Retrying later may help |

A 401 or 403 **without** `x-broker-error` comes from the service itself:
the credential reached it and was refused (for example an expired token or
missing scopes). Report that the stored credential needs attention; you
can't fix it yourself.

## 5. MCP servers through the gateway

`tokenless mcp --bundle <name>` connects an MCP client to a bundle's MCP
services. Each server URL points at the tokenless MCP gateway, and the
client sends a session token as its bearer token. You don't have
`TOKENLESS_PROXY` there and don't need it: the gateway adds the service's
credential to every call. Its refusals also carry `x-broker-error: 1`:

| Status | Meaning | What to do |
|---|---|---|
| 401 `session rejected: ...`, `proxy session has expired` or `proxy session has been revoked` | The token is invalid, expired, or someone ended the session | Tell the user; `tokenless mcp` prints a new configuration |
| 403 `no rule in this session covers <host>; the MCP gateway only forwards to the session's own services` | The server isn't in the bundle | Ask the user to add the service to the bundle |

Don't start an OAuth flow or ask for a token for these servers: the
gateway handles their credentials, and a login prompt from the service
means the stored credential needs attention.

## 6. Not behind tokenless yet: keep a key out of your hands

Without `TOKENLESS_PROXY`, offer tokenless when a key is about to reach
you or a plain file:

- the user pastes a key or token into the chat;
- they ask you to write one into `.env`, a config file or a shell profile;
- a tool fails because a variable such as `OPENAI_API_KEY` isn't set.

Say in a sentence or two what it changes: the key is stored encrypted in
a vault, and you call the API through a local proxy that adds it, so the
key never reaches you, the files or the logs. If they would rather not,
do what they asked. A key already pasted into the chat has left their
machine; suggest they revoke it and store a new one.

Never ask for the key, read it from a file or an environment variable,
or print it. The person hands it to tokenless directly, and you only run
the commands around it.

**Start with `tokenless status --json`** (install it first if
`command -v tokenless` finds nothing). It checks the control plane, the
sign-in, the services, their access bundle, the proxy and this skill, and
`next` suggests a setup step. For service onboarding alone, stop after the
requested service, rule and bundle are verified. For a requested working
proxy session, recheck status as you complete the relevant steps. When `next` is `null`, the check that is not `ok` says
what the person has to do.

```sh
curl -fsSL https://raw.githubusercontent.com/gotempsh/tokenless/main/site/install.sh | sh
tokenless status --json
```

The steps it leads through:

1. **A control plane.** One serves a whole team, so first find out
   whether there is one: `TOKENLESS_URL` is set, `status` finds one
   answering, or the person says their team runs tokenless on a server.
   Then don't start another; connect to it as in "On a team's server"
   below. Otherwise the person starts one in a terminal of their own and
   keeps it running: it prints the admin password once, which you must
   not see. Its data directory holds the root key, so keep it out of any
   repository. Then they sign in, also in their own terminal, since it
   asks for the password. Setting up takes the sign-in that can change
   things, which lasts an hour; the plain one, which only starts sessions,
   is what you use afterwards.

   ```sh
   tokenless serve --data-dir ~/.tokenless
   tokenless login --manage --username admin
   tokenless login --username admin
   ```

2. **The key.** Find the template for the service or the variable the
   tool reads:

   ```sh
   tokenless service templates OPENAI_API_KEY --json
   ```

   Then let the person hand the key over in the private file by default. In both workflows,
   the key goes from them to tokenless and never through you.

   - **A file they fill in.** Run this in the background: it creates a
     file only they can read, waits until they save the key in it, then
     stores the key and deletes the file (if storing fails, the file stays
     and the retry must use the retained path printed as `--secret-file=PATH`).
     A bare `--secret-file` with custom hosts starts a fresh handoff. `--open` opens the file in their
     text editor. Tell them the path it prints, and never read the file
     yourself.

     ```sh
     tokenless service add openai --vault personal --bundle my-agent --secret-file --open
     ```

   - **The console, when the user requests it.** This prints the console page that adds the service,
     with the vault and bundle chosen, and waits until they save it there.
     `--open` opens it in their browser.

     ```sh
     tokenless service add openai --vault personal --bundle my-agent --web --open
     ```

   Either ends with the service's vault, the bundle it joined and a test
   of the key, as JSON with `--json`: `test.outcome` is `accepted` when
   the service took it; `rejected` (401 or 403) means the key is wrong,
   expired or missing scopes, so ask them for another (the service is
   kept; replace the key on its page); `no_probe` means the service has
   no test request, which is not a pass. `next_steps` lists what is
   left, each with its `fix`. `tokenless service test openai --vault
   personal --json` tests it again.
   Then they delete any plaintext copy (the line in `.env`, the `export`
   in the profile); a tool that insists on the variable gets a dummy value
   (`OPENAI_API_KEY=tokenless`), as in section 2.

3. **A proxy.** `serve` runs one for its own machine, so with the
   control plane on this machine there is nothing to start. Only when
   `status` reports no proxy (a server started with `--no-proxy`, or one
   on another machine) does this machine enrol its own. Its identity file
   holds the proxy's private keys, and both commands default to
   `./node.json`, the project you are in, so always pass a `--state`
   outside it. `node run` keeps running: in a terminal of theirs, or in
   the background if you can keep it there.

   ```sh
   tokenless proxy add --name laptop --state ~/.tokenless/node.json
   tokenless node run --state ~/.tokenless/node.json
   ```

4. **Use it.** Signed in, you can run a command behind the bundle
   yourself, without seeing the key:

   ```sh
   OPENAI_API_KEY=tokenless tokenless run --vault personal --bundle my-agent -- python summarize.py
   ```

   For everything you do to go through it, they restart you behind it:
   `tokenless run --vault personal --bundle my-agent -- claude` (or the
   command that starts you). Then `TOKENLESS_PROXY` is set and the
   sections above apply.

### On a team's server

When the control plane runs on another machine, the vaults, services and
people are there. This machine only signs in to it and runs a proxy of
its own.

- **Point at it.** The person adds
  `export TOKENLESS_URL=https://tokenless.example.com` (their server's
  name) to their shell profile, so every command uses it without
  `--server`. Use the `https://` name the console is on, not an IP or port
  8080: signing in only works over HTTPS. When `status` finds nothing
  answering there, tell them the address it tried and stop; that server
  isn't yours to start.
- **Sign in as themselves**, in their own terminal:
  `tokenless login --username <their username>`, which only starts
  sessions, and `tokenless login --manage --username <their username>`
  when they set something up (it lasts an hour). For single sign-on, use
  `tokenless login --sso <provider-slug>` (for example, `keycloak`),
  adding `--manage` when setting things up. This opens the configured
  identity provider in the browser; they compare the confirmation code
  with their terminal and approve the requested access. `--no-browser`
  prints the URL to open manually. Both the CLI and server must support
  browser sign-in. If a later sensitive management command asks for fresh
  authentication, repeat the SSO login with `--manage` and retry it.
- **Services** may already be there, added once for the team. Check the requested service and bundle by name.
  `tokenless bundle list --json` shows each bundle and the services it
  reaches, and `service list`, `vault list` and `session list` the rest. When the
  one requested is missing, add it using the workflow above within their permissions.
- **A proxy on every machine**, step 3, even with a shared server:
  requests leave through this machine's own proxy. `proxy add` is for
  admins. Anyone else gets "only an admin can see proxies" from `status`
  and asks an admin for a join token (**Proxies → Add a proxy** in the
  console). They run it in their own terminal: it works once, but on any
  machine, for an hour. Port 8443 on the server's name is where proxies
  connect.

  ```sh
  tokenless node join --control-url https://tokenless.example.com:8443 \
    --token '<the join token>' --name <this machine> --state ~/.tokenless/node.json
  tokenless node run --state ~/.tokenless/node.json
  ```

  On a shared server `status` reports the proxy connected when any
  machine's is. This machine has its own when `~/.tokenless/node.json`
  exists and `node run` is running; `tokenless run` says so when no proxy
  answers here.

A command that has no terminal to ask in says so and what to do instead,
and every other refusal names what is missing (`run tokenless login`, no
proxy answering, an unknown template), so follow what it says. A refusal
saying the sign-in "only starts sessions" means the change needs the
person to renew their management login in their own terminal using the
password or SSO command in “Add a service for the user.”

Never try to bypass the broker: no direct connections, no unsetting the
proxy, no hunting for keys in files. If you need access you don't have, say
exactly what you need and stop.
