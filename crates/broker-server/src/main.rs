// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `tokenless` binary: `serve` runs the control plane, `node join`
//! enrols a data plane, `node run` runs it, and `session` / `run` put an
//! agent behind it with a session minted from an access bundle.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use broker_server::launcher::account::{
    self, ConsoleClient, Prompter, SessionStore, SessionVault, SignIn, Stored,
};
use broker_server::launcher::client::{ApiClient, Credentials, MintRequest, PortServices};
use broker_server::launcher::inject::{self, Assignment};
use broker_server::launcher::port::{check_listen, check_proxy, PortPassword, SessionPort};
use broker_server::launcher::session::LiveSession;
use broker_server::launcher::skill;
use broker_server::launcher::trust::{
    agent_env, fingerprint, fingerprints_match, placeholder_env, shell_quote, write_trust_files,
    TrustFiles,
};
use broker_server::launcher::{parse_duration_secs, parse_label, LauncherError};
use broker_server::local_proxy::{self, LocalProxyConfig};
use broker_server::telemetry::{self, Component, Settings as TelemetrySettings, Telemetry};
use broker_server::update::{self, Outcome as UpdateOutcome, UpdateError};
use broker_server::{KmsConfig, NewRootKey, RootKeyInput, Server, ServerConfig};
use clap::{Parser, Subcommand};
use messages::{detail, say};
use serde::Serialize;
use tokenless_dataplane::node::{enroll, NodeIdentity};
use tokenless_dataplane::{DataPlane, DataPlaneConfig};
use tracing::{error, info, warn};
use tracing_subscriber::filter::{filter_fn, FilterExt};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer as _};
use zeroize::Zeroizing;

mod alerts;
mod console_api;
mod keys;
mod list;
mod members;
mod messages;
mod setup;
mod sign_ins;
mod tripwires;

#[derive(Parser)]
#[command(
    name = "tokenless",
    version = update::VERSION,
    about = "Credential broker for AI agents",
    after_help = "New here, or setting up for someone? Start with: tokenless status"
)]
struct Cli {
    /// Also say what tokenless itself does (sessions, ports, proxy) on
    /// standard error. Without it `run`, `session` and `mcp` print nothing of
    /// their own when they succeed, so their output is only the command's.
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Discover and call the management operations used by the web console.
    Api {
        #[command(subcommand)]
        command: console_api::Command,
    },
    /// Run the control plane: management API, UI and node API.
    Serve(ServeArgs),
    /// Sign in as a person and keep the session in the OS keychain.
    ///
    /// By default the sign-in only finds access bundles and starts sessions
    /// from them (`tokenless run`), whatever your roles allow: keep it on
    /// machines that run agents. With --manage it can do everything your
    /// roles allow for an hour, for the commands that change the broker
    /// (`service add`, `proxy add`, ...); it is kept apart, and `run` never
    /// uses it.
    ///
    /// Examples:
    ///   tokenless login --username ana
    ///   tokenless login --manage --username ana
    #[command(verbatim_doc_comment)]
    Login {
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
        /// Asked for when not given.
        #[arg(long)]
        username: Option<String>,
        /// Sign in in the browser using this configured OIDC provider slug (for example keycloak).
        #[arg(long, conflicts_with = "username")]
        sso: Option<String>,
        /// Print the sign-in URL without opening the browser.
        #[arg(long, requires = "sso")]
        no_browser: bool,
        /// Sign in for an hour with everything your roles allow.
        #[arg(long)]
        manage: bool,
    },
    /// Sign out and remove the session from the OS keychain.
    Logout {
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// What the proxies reported that someone should look at now: a
    /// session cut off, refused often or used through a second proxy.
    /// Needs `tokenless login --manage`.
    Alerts {
        #[command(subcommand)]
        command: AlertCommand,
    },
    /// Decoy credentials to plant on an agent's machine: a request that
    /// carries one cuts its session off and raises an alert. Needs
    /// `tokenless login --manage`.
    Tripwire {
        #[command(subcommand)]
        command: TripwireCommand,
    },
    /// The browsers and CLI logins signed in as you, and ending them: a
    /// lost laptop, a machine you no longer use. Needs `tokenless login --manage`.
    SignIns {
        #[command(subcommand)]
        command: SignInCommand,
    },
    /// What is set up on this machine (control plane, sign-in, services,
    /// proxy, agent skill) and the one command to run next. Exits 0 when
    /// agents can be started behind tokenless, 1 when something is missing.
    ///
    /// Examples:
    ///   tokenless status
    ///   tokenless status --json
    #[command(verbatim_doc_comment)]
    Status {
        /// Print the report as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = setup::DEFAULT_SERVER)]
        server: String,
    },
    /// Vaults: where services, rules and bundles live, and who works in
    /// each. Listing needs `tokenless login`; the rest `tokenless login --manage`.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Services agents can use. Listing needs `tokenless login`; adding
    /// and changing them `tokenless login --manage`.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Access bundles: the services a kind of job may use, that sessions
    /// are minted from. Listing needs `tokenless login`; the rest
    /// `tokenless login --manage`.
    Bundle {
        #[command(subcommand)]
        command: BundleCommand,
    },
    /// Proxies that inject credentials. Needs `tokenless login --manage`
    /// to add or approve one.
    Proxy {
        #[command(subcommand)]
        command: ProxyCommand,
    },
    /// Server administration, run on the server's host with its data
    /// directory.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Data plane node commands.
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Proxy sessions for agents: mint one, end one, or open a session port.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Run a command behind a session port. Uses the session whose token is
    /// in TOKENLESS_SESSION_TOKEN (create one on the bundle's page), or mints
    /// one from --bundle, renews it while the command runs and ends it when
    /// it exits. Points the command at the proxy with the broker CA trusted.
    ///
    /// Variables can be filled by reference, as `NAME=cb://<service>/<field>`
    /// arguments or lines of an `--env-file`: each becomes the placeholder
    /// the proxy swaps for that secret, never the secret itself. Other
    /// values are passed through as written.
    ///
    /// Examples:
    ///   TOKENLESS_SESSION_TOKEN=v4.public... tokenless run -- claude
    ///   tokenless run --bundle code-review -- claude
    ///   tokenless exec --bundle deploy GITHUB_TOKEN=cb://github/token -- ./release.sh
    #[command(visible_alias = "exec", verbatim_doc_comment)]
    Run(RunArgs),
    /// Connect an MCP client (Claude Code, Cursor, ...) to the MCP servers
    /// of an access bundle. Mints a long-lived session and prints, for each
    /// MCP service, the gateway URL with the session token as its bearer
    /// token. The client never sees the service's credential; end the
    /// session on the Sessions page to cut it off.
    ///
    /// Examples:
    ///   tokenless mcp --bundle code-review
    ///   tokenless mcp --bundle code-review --format json
    #[command(verbatim_doc_comment)]
    Mcp(McpArgs),
    /// Print the agent skill, or install it where agents find skills. It
    /// tells an agent behind the broker how to see what it can reach, use
    /// placeholders and read the proxy's errors.
    Skill {
        /// Install it as `npx skills add -g` does: in ~/.agents/skills,
        /// which Codex and most other agents read, linked from
        /// ~/.claude/skills when Claude Code is set up.
        #[arg(long)]
        install: bool,
        /// Install it in this project's .agents/skills (and .claude/skills)
        /// instead, for everyone working on it.
        #[arg(long, requires = "install", conflicts_with = "dir")]
        project: bool,
        /// Copy it into .claude/skills instead of linking it.
        #[arg(long, requires = "install", conflicts_with = "dir")]
        copy: bool,
        /// Write only <dir>/tokenless/SKILL.md, for an agent that reads
        /// skills somewhere else.
        #[arg(long, requires = "install")]
        dir: Option<PathBuf>,
        /// Replace an installed copy that differs from this version.
        #[arg(long, requires = "install")]
        force: bool,
    },
    /// Replace this binary with the latest release, checked against the
    /// release's SHA256SUMS (and its signature, when cosign is installed).
    /// Running servers and proxies keep the old version until restarted.
    Update(UpdateArgs),
}

#[derive(clap::Args)]
struct UpdateArgs {
    /// Only say whether a newer release exists. Exits 10 when one does,
    /// 0 when this is the latest.
    #[arg(long, conflicts_with = "release")]
    check: bool,
    /// Install this release, such as v0.3.0, instead of the latest; even
    /// an older one.
    #[arg(long)]
    release: Option<String>,
    /// Refuse to update unless cosign verifies the release's signature.
    #[arg(long)]
    require_signature: bool,
    /// GitHub repository the releases come from.
    #[arg(long, env = "TOKENLESS_REPO", default_value = update::DEFAULT_REPO)]
    repo: String,
    /// Base URL holding the release files instead of GitHub, for mirrors.
    #[arg(long, env = "TOKENLESS_DOWNLOAD_URL")]
    download_url: Option<String>,
    /// A PEM file of CAs to trust for the downloads, besides the public
    /// ones: for a mirror with an internal CA, or a TLS-inspecting proxy.
    #[arg(long, env = "TOKENLESS_DOWNLOAD_CA")]
    download_ca: Option<PathBuf>,
}

#[derive(clap::Args)]
struct BrokerArgs {
    /// Management API URL.
    #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
    server: String,
    /// File holding the API key (`cbk_...`). Without it the key is read
    /// from TOKENLESS_API_KEY, or the `tokenless login` session is used.
    #[arg(long)]
    api_key_file: Option<PathBuf>,
}

#[derive(clap::Args)]
struct MintArgs {
    #[command(flatten)]
    broker: BrokerArgs,
    /// Vault name or id. Not needed with a vault-bound API key.
    #[arg(long, env = "TOKENLESS_VAULT")]
    vault: Option<String>,
    /// Access bundle to mint the session from, by name or id.
    #[arg(long, env = "TOKENLESS_BUNDLE")]
    bundle: Option<String>,
    /// Lifetime of each session (e.g. 90s, 15m, 1h; default 15m), within
    /// the longest Settings allow. The session port renews the session
    /// before it runs out.
    #[arg(long)]
    ttl: Option<String>,
    /// Requests each session may make through the proxy.
    #[arg(long)]
    request_limit: Option<u64>,
    /// Label shown on the Sessions page, as key=value (repeatable).
    #[arg(long = "label")]
    labels: Vec<String>,
    /// The session's name on the Sessions page (the `name` label).
    #[arg(long)]
    name: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum McpFormat {
    /// `claude mcp add` commands.
    Claude,
    /// An `mcpServers` JSON block for other clients.
    Json,
}

#[derive(clap::Args)]
struct McpArgs {
    #[command(flatten)]
    broker: BrokerArgs,
    /// Vault name or id. Not needed with a vault-bound API key.
    #[arg(long, env = "TOKENLESS_VAULT")]
    vault: Option<String>,
    /// Access bundle whose MCP services to connect, by name or id.
    #[arg(long, env = "TOKENLESS_BUNDLE")]
    bundle: String,
    /// Lifetime of the token (e.g. 8h, 7d). Default: the longest Settings
    /// allow, since the client keeps it in its configuration.
    #[arg(long)]
    ttl: Option<String>,
    /// Label shown on the Sessions page, as key=value (repeatable).
    #[arg(long = "label")]
    labels: Vec<String>,
    /// The node's MCP gateway (`node run --mcp-listen`).
    #[arg(
        long,
        env = "TOKENLESS_MCP_GATEWAY",
        default_value = broker_server::launcher::mcp::DEFAULT_GATEWAY
    )]
    gateway: String,
    #[arg(long, value_enum, default_value_t = McpFormat::Claude)]
    format: McpFormat,
}

#[derive(clap::Args)]
struct PortArgs {
    /// The data plane proxy to relay to (`node run --listen`).
    #[arg(
        long,
        env = "TOKENLESS_PROXY_ADDRESS",
        default_value = "127.0.0.1:3128"
    )]
    proxy: String,
    /// Refuse to start unless the interception CA has this SHA-256
    /// fingerprint (copy it from the Proxies page).
    #[arg(long)]
    ca_fingerprint: Option<String>,
    /// PEM roots to combine with the broker CA for the agent (default: the
    /// system roots, or SSL_CERT_FILE).
    #[arg(long)]
    trust_base: Option<PathBuf>,
    /// Let the session port take connections without the password it puts
    /// in HTTPS_PROXY, for a client that can't send proxy credentials. Any
    /// process on this machine, any user's, can then use the session.
    #[arg(long)]
    no_port_password: bool,
}

/// Where an existing session's token comes from, instead of minting one.
#[derive(clap::Args)]
struct GivenSessionArgs {
    /// File holding a session token (`v4.public...`) to use instead of
    /// minting one. Without it the token is read from
    /// TOKENLESS_SESSION_TOKEN. It is used as is: not renewed, not ended.
    #[arg(long, conflicts_with = "bundle")]
    session_token_file: Option<PathBuf>,
}

#[derive(clap::Args)]
struct RunArgs {
    #[command(flatten)]
    mint: MintArgs,
    #[command(flatten)]
    given: GivenSessionArgs,
    #[command(flatten)]
    port: PortArgs,
    /// Session port address; loopback only. Default: a free port.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// Dotenv-style file of `NAME=cb://<service>/<field>` or `NAME=value`
    /// lines (repeatable). It holds references, not secrets, so it can be
    /// committed. Later files and NAME=... arguments override earlier ones.
    #[arg(long = "env-file", value_name = "PATH")]
    env_files: Vec<PathBuf>,
    /// Variables to set, as `NAME=cb://<service>/<field>` or `NAME=value`.
    #[arg(value_name = "NAME=VALUE")]
    assignments: Vec<String>,
    /// Don't say so when the command is Claude Code or Codex and the
    /// tokenless skill isn't installed. From the environment, `0`, `false`, `no`,
    /// `off` and empty mean no; anything else means yes.
    #[arg(
        long,
        env = "TOKENLESS_NO_SKILL_HINT",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    no_skill_hint: bool,
    /// The command to run, after `--`.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum VaultCommand {
    /// List the vaults you can see, with how many services and bundles
    /// each holds.
    ///
    /// Examples:
    ///   tokenless vault list
    ///   tokenless vault list --json
    #[command(verbatim_doc_comment)]
    List {
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Who works in a vault, and with which role: admin (adds and changes
    /// services, and decides who is a member), editor (changes rules,
    /// bundles and launcher keys), viewer (reads them) or runner (only
    /// starts sessions from its bundles).
    Member {
        #[command(subcommand)]
        command: MemberCommand,
    },
    /// Joins a vault you oversee as an instance admin, as one of its
    /// admins. Instance admins see every vault but cannot read or change
    /// one they are not a member of; joining is recorded in the audit log
    /// and asks you to confirm it is you.
    ///
    /// Examples:
    ///   tokenless vault join work
    #[command(verbatim_doc_comment)]
    Join {
        /// The vault, by name or id.
        vault: String,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

#[derive(Subcommand)]
enum MemberCommand {
    /// Lists a vault's members and their roles.
    ///
    /// Examples:
    ///   tokenless vault member list work
    ///   tokenless vault member list work --json
    #[command(verbatim_doc_comment)]
    List {
        /// The vault, by name or id.
        vault: String,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Adds a person to a vault, or changes their role there. Needs the
    /// vault's admin role, and asks you to confirm it is you.
    ///
    /// Examples:
    ///   tokenless vault member set work alice --role editor
    ///   tokenless vault member set work ci-laptop-owner --role runner
    #[command(verbatim_doc_comment)]
    Set {
        /// The vault, by name or id.
        vault: String,
        /// The person's username.
        username: String,
        /// Their role in the vault.
        #[arg(long, value_enum)]
        role: members::VaultRoleArg,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Removes a person from a vault. Their sign-ins stay, but they no
    /// longer reach anything in it. Anyone may leave a vault; a vault always
    /// keeps one admin.
    ///
    /// Examples:
    ///   tokenless vault member remove work alice
    #[command(verbatim_doc_comment)]
    Remove {
        /// The vault, by name or id.
        vault: String,
        /// The person's username.
        username: String,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

#[derive(Subcommand)]
enum BundleCommand {
    /// List access bundles with the services their rules reach.
    ///
    /// Examples:
    ///   tokenless bundle list
    ///   tokenless bundle list --vault work --json
    #[command(verbatim_doc_comment)]
    List {
        /// Only this vault's, by name or id.
        #[arg(long)]
        vault: Option<String>,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Launcher keys: what an agent machine starts its sessions with,
    /// instead of a person's sign-in. A key only starts sessions from its
    /// bundle, with the limits it was given.
    Key {
        #[command(subcommand)]
        command: BundleKeyCommand,
    },
}

#[derive(Subcommand)]
enum BundleKeyCommand {
    /// Create a launcher key for an agent machine. Prints the key on stdout
    /// (shown only once) and how to use it on stderr.
    ///
    /// Examples:
    ///   tokenless bundle key add code-review --name build-runner > runner.key
    ///   tokenless bundle key add deploy --vault work --name ci --ttl 10m --request-limit 500
    #[command(verbatim_doc_comment)]
    Add {
        /// The access bundle, by name or id.
        bundle: String,
        /// Vault name or id. Not needed when there is only one.
        #[arg(long)]
        vault: Option<String>,
        /// What the key is for, such as the machine it goes on.
        #[arg(long)]
        name: String,
        /// The longest session the key starts (e.g. 10m, 1h; default 15m).
        #[arg(long)]
        ttl: Option<String>,
        /// Requests each session may make through the proxy.
        #[arg(long)]
        request_limit: Option<u64>,
        /// Only this proxy (name or id) accepts the key's sessions.
        #[arg(long)]
        proxy: Option<String>,
        /// Label stamped on every session the key starts, as key=value
        /// (repeatable).
        #[arg(long = "label")]
        labels: Vec<String>,
        /// Days until the key stops working (default 90, at most 365).
        #[arg(long)]
        expires_in_days: Option<u32>,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// List launcher keys, newest first, with when each was last used.
    List {
        /// Vault name or id. Not needed when there is only one.
        #[arg(long)]
        vault: Option<String>,
        /// Only this bundle's keys, by name or id.
        #[arg(long)]
        bundle: Option<String>,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Revoke a launcher key and end the live sessions it started.
    Revoke {
        /// The key's name, prefix (cbk_...) or id.
        key: String,
        /// Vault name or id. Not needed when there is only one.
        #[arg(long)]
        vault: Option<String>,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

#[derive(Subcommand)]
enum TripwireCommand {
    /// Create a decoy and print how to plant it. The decoy is shown once.
    ///
    /// Examples:
    ///   tokenless tripwire add --kind aws --name build-runner >> ~/.aws/credentials
    ///   tokenless tripwire add --kind github --name laptop --vault work >> .env.local
    #[command(verbatim_doc_comment)]
    Add {
        /// What it looks like: aws, github, openai or generic.
        #[arg(long)]
        kind: String,
        /// Where it is planted, such as the machine's name.
        #[arg(long)]
        name: String,
        /// The vault, when there is more than one.
        #[arg(long)]
        vault: Option<String>,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// List a vault's tripwires and when each was last tripped.
    List {
        #[arg(long)]
        vault: Option<String>,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Delete one, by name, the start `list` shows or id: proxies stop
    /// looking for it.
    Remove {
        tripwire: String,
        #[arg(long)]
        vault: Option<String>,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

#[derive(Subcommand)]
enum AlertCommand {
    /// List alerts nobody has acknowledged yet, newest first.
    ///
    /// Examples:
    ///   tokenless alerts list
    ///   tokenless alerts list --all --json
    #[command(verbatim_doc_comment)]
    List {
        /// The acknowledged ones too.
        #[arg(long)]
        all: bool,
        /// Print every one as JSON, for agents and scripts; the table
        /// shows the newest 50.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Mark an alert looked at, so it leaves the open list.
    ///
    /// Example:
    ///   tokenless alerts ack 3f9c2a1b
    #[command(verbatim_doc_comment)]
    Ack {
        /// The alert's id, or its start as `list` shows it.
        alert: String,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

#[derive(Subcommand)]
enum SignInCommand {
    /// List sign-ins, newest first, with the client and when each was
    /// last used.
    ///
    /// Examples:
    ///   tokenless sign-ins list
    ///   tokenless sign-ins list --user ada
    #[command(verbatim_doc_comment)]
    List {
        /// Someone else's sign-ins (admins only), by username.
        #[arg(long)]
        user: Option<String>,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// End a sign-in: one of yours, all of yours but this one, or all of
    /// someone's (admins only).
    ///
    /// Examples:
    ///   tokenless sign-ins revoke 3f9c2a1b
    ///   tokenless sign-ins revoke --others
    ///   tokenless sign-ins revoke --user ada
    #[command(verbatim_doc_comment)]
    #[command(group(clap::ArgGroup::new("which").required(true).args(["sign_in", "others", "user"])))]
    Revoke {
        /// The sign-in's id, or its start as `list` shows it.
        sign_in: Option<String>,
        /// Every sign-in of yours but this one.
        #[arg(long)]
        others: bool,
        /// Every sign-in of this person, by username.
        #[arg(long)]
        user: Option<String>,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

#[derive(Subcommand)]
enum SessionCommand {
    /// List sessions, newest first: the active ones, or with --all also
    /// those that expired or were revoked. The ID is what `session revoke
    /// --id` takes. Needs `tokenless login --manage`.
    ///
    /// Examples:
    ///   tokenless session list
    ///   tokenless session list --bundle code-review --all
    #[command(verbatim_doc_comment)]
    List {
        /// Only this vault's, by name or id.
        #[arg(long)]
        vault: Option<String>,
        /// Only those minted from this access bundle, by name or id.
        #[arg(long)]
        bundle: Option<String>,
        /// Include sessions that expired or were revoked.
        #[arg(long)]
        all: bool,
        /// How many to show at most.
        #[arg(long, default_value_t = list::DEFAULT_SESSION_LIMIT, value_parser = parse_limit)]
        limit: usize,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Mint a session from an access bundle and print its token.
    Create {
        #[command(flatten)]
        mint: MintArgs,
        /// Print the session record and token as JSON instead.
        #[arg(long)]
        json: bool,
    },
    /// End a session: the one whose token is in
    /// TOKENLESS_SESSION_TOKEN, or `--id` with an API key allowed to
    /// revoke sessions.
    Revoke {
        #[command(flatten)]
        broker: BrokerArgs,
        #[arg(long)]
        id: Option<String>,
        /// File holding the token of the session to end, instead of
        /// TOKENLESS_SESSION_TOKEN.
        #[arg(long, conflicts_with = "id")]
        session_token_file: Option<PathBuf>,
    },
    /// Show what a session can reach and which placeholders it accepts.
    /// Inside `run` or behind `session start` it asks the session port
    /// (TOKENLESS_PROXY); otherwise it uses the token in
    /// TOKENLESS_SESSION_TOKEN.
    Info {
        #[command(flatten)]
        broker: BrokerArgs,
        /// Print JSON instead.
        #[arg(long)]
        json: bool,
    },
    /// Open a session port: a loopback proxy address that adds a session
    /// from the bundle to every request. Runs until Ctrl-C, renewing the
    /// session, then ends it. Point agents at it with the printed exports.
    Start {
        #[command(flatten)]
        mint: MintArgs,
        #[command(flatten)]
        given: GivenSessionArgs,
        #[command(flatten)]
        port: PortArgs,
        /// Session port address; loopback only.
        #[arg(long, default_value = "127.0.0.1:17323")]
        listen: SocketAddr,
        /// Also write the exports to this file (mode 0600) to `source` it.
        #[arg(long)]
        env_file: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
struct ServeArgs {
    /// Directory for the SQLite database (and the root key, when none is
    /// supplied).
    #[arg(long, default_value = "./data")]
    data_dir: PathBuf,
    #[command(flatten)]
    key: RootKeyArgs,
    /// Database URL (default: sqlite://<data-dir>/broker.db).
    #[arg(long)]
    database_url: Option<String>,
    /// Management API / UI listener. Off loopback, serve it over TLS with
    /// --api-tls-cert/--api-tls-key or put a TLS-terminating proxy in front.
    #[arg(long, default_value = "127.0.0.1:8080")]
    api_listen: SocketAddr,
    /// PEM certificate chain for serving the management API over HTTPS.
    /// Reloaded within a minute when the file changes.
    #[arg(long, requires = "api_tls_key")]
    api_tls_cert: Option<PathBuf>,
    /// PEM private key matching --api-tls-cert.
    #[arg(long, requires = "api_tls_cert")]
    api_tls_key: Option<PathBuf>,
    /// Node API listener (TLS, mTLS for enrolled nodes).
    #[arg(long, default_value = "127.0.0.1:8443")]
    node_listen: SocketAddr,
    /// Name or IP to put in the node API certificate (repeatable).
    #[arg(long = "node-api-name", default_values_t = vec!["localhost".to_string(), "127.0.0.1".to_string()])]
    node_api_names: Vec<String>,
    /// Serve the console from this built directory instead of the one
    /// compiled into the binary (for console development).
    #[arg(long)]
    ui_dir: Option<PathBuf>,
    /// Extra PEM file of CAs trusted for credential validation requests,
    /// e.g. a self-hosted service's private CA (repeatable).
    #[arg(long = "validation-ca")]
    validation_ca: Vec<PathBuf>,
    /// Never send a credential's test request upstream: a service with one
    /// is reported as not tested because tests are off (a service without
    /// one still says it has none). For a server that must make no
    /// outbound calls of its own.
    #[arg(long, env = "TOKENLESS_NO_CREDENTIAL_TESTS", value_parser = clap::builder::FalseyValueParser::new())]
    no_credential_tests: bool,
    /// Snapshot lease in seconds; nodes fail closed when it lapses.
    #[arg(long, default_value_t = 60)]
    lease_secs: u32,
    /// Do not run the built-in proxy, for a server whose proxies run on the
    /// agents' machines (tokenless node join, then node run, there). In
    /// TOKENLESS_NO_BUILTIN_PROXY, `0`, `false`, `no`, `off` and empty
    /// mean no; anything else means yes.
    #[arg(
        long,
        env = "TOKENLESS_NO_BUILTIN_PROXY",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    no_proxy: bool,
    /// Where the built-in proxy listens for agents on this machine. Keep it
    /// on loopback or a private address.
    #[arg(long, default_value = "127.0.0.1:3128")]
    proxy_listen: SocketAddr,
    /// The built-in proxy's MCP gateway (see `tokenless mcp`).
    #[arg(long, default_value = "127.0.0.1:3129")]
    proxy_mcp_listen: SocketAddr,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Add a service from a template: stores its credential encrypted,
    /// tests it with the template's test request (status code and host
    /// only, never the secret), lets the access bundle use it, and lists
    /// the next steps to an agent using it. The credential comes from a prompt
    /// that does not echo it, standard input when piped (one field), a file
    /// the person fills in (--secret-file), or the console (--web). The last
    /// two let an agent run this for a person without seeing the secret.
    ///
    /// Examples:
    ///   tokenless service add github --vault work --bundle code-review
    ///   gh auth token | tokenless service add github --vault work --bundle code-review
    ///   tokenless service add openai --vault personal --bundle my-agent --secret-file
    ///   tokenless service add openai --vault personal --bundle my-agent --web --open
    #[command(verbatim_doc_comment)]
    Add {
        /// Template id, as on the console's Templates page (github, openai, ...).
        template: String,
        /// Vault to add it to; created when there is none with this name.
        #[arg(long, default_value = "default")]
        vault: String,
        /// Access bundle agents start with (`--bundle` of `tokenless run`);
        /// created when the vault has none with this name.
        #[arg(long)]
        bundle: Option<String>,
        /// Service name (default: the template id).
        #[arg(long)]
        name: Option<String>,
        /// Override the template's destination with HOST[:PORT]. Repeat for multiple hosts.
        #[arg(long = "host", value_name = "HOST[:PORT]", value_parser = parse_service_host, conflicts_with = "web")]
        hosts: Vec<String>,
        /// Let agents only read (GET and HEAD).
        #[arg(long)]
        read_only: bool,
        /// Read the credential from a file the person fills in, and wipe and
        /// delete it once the credential is stored. The file is created
        /// (mode 0600) if missing, at ~/.tokenless/incoming/<template>
        /// without a path (a fresh filename for custom hosts), and the command waits until it is saved. A file
        /// that was already there is only deleted once its key is stored.
        #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "", conflicts_with = "web")]
        secret_file: Option<String>,
        /// Don't take the credential here: print the console page that adds
        /// this service, where the person types it, and wait until it is saved.
        #[arg(long, conflicts_with_all = ["name", "read_only"])]
        web: bool,
        /// Open the page (--web) in the browser, or the file (--secret-file)
        /// in the text editor.
        #[arg(long)]
        open: bool,
        /// How long --secret-file and --web wait for the person: 90s, 15m, 1h.
        #[arg(long, default_value = "15m", value_parser = parse_wait)]
        wait: Duration,
        /// With --web, print the page and exit without waiting.
        #[arg(long, requires = "web")]
        no_wait: bool,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Test a service: send its template's test request (a GET or HEAD to
    /// the service's own host) with the stored credential, and say whether
    /// the service accepted it. Only the status code and host are shown,
    /// never the secret or the response. `service add` runs it too.
    /// Exits 0 when the credential was accepted or the service has no test
    /// request, 1 otherwise.
    ///
    /// Examples:
    ///   tokenless service test github --vault work
    ///   tokenless service test openai --json
    #[command(verbatim_doc_comment)]
    Test {
        /// The service, by name or id.
        service: String,
        /// Its vault, by name or id. Not needed when there is only one.
        #[arg(long)]
        vault: Option<String>,
        /// Print the result as JSON, with the next steps.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// List services with their template, the hosts they reach and when
    /// their secret expires. Secrets themselves are never shown.
    ///
    /// Examples:
    ///   tokenless service list
    ///   tokenless service list --vault work --json
    #[command(verbatim_doc_comment)]
    List {
        /// Only this vault's, by name or id.
        #[arg(long)]
        vault: Option<String>,
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Find the template for a service by its ID, name, host or the
    /// variable a tool reads its key from. Lists the control plane's
    /// templates when signed in, the built-in ones otherwise.
    ///
    /// Examples:
    ///   tokenless service templates OPENAI_API_KEY
    ///   tokenless service templates api.github.com --json
    #[command(verbatim_doc_comment)]
    Templates {
        /// Part of an ID, name, alias, host or variable; all when left out.
        query: Option<String>,
        /// Print the templates as JSON, with their fields and hosts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

/// A `--limit`: 1 to 1000.
fn parse_limit(raw: &str) -> Result<usize, String> {
    match raw.parse::<usize>() {
        Ok(n @ 1..=1000) => Ok(n),
        _ => Err(format!("'{raw}' is not a number from 1 to 1000")),
    }
}

fn parse_wait(raw: &str) -> Result<Duration, String> {
    parse_duration_secs(raw)
        .map(Duration::from_secs)
        .map_err(|e| e.to_string())
}

#[derive(Subcommand)]
enum ProxyCommand {
    /// List proxies: whether each is connected, and when it last checked
    /// in. Admins only.
    ///
    /// Examples:
    ///   tokenless proxy list
    ///   tokenless proxy list --json
    #[command(verbatim_doc_comment)]
    List {
        /// Print the rows as JSON, for agents and scripts.
        #[arg(long)]
        json: bool,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
    /// Enrol this machine as a proxy. Start it afterwards with
    /// `tokenless node run`.
    Add {
        /// Name shown on the Proxies page.
        #[arg(long, default_value = "node")]
        name: String,
        /// Where to store the proxy's identity (mode 0600).
        #[arg(long, default_value = "./node.json")]
        state: PathBuf,
        /// Node API URL (default: port 8443 of the --server host).
        #[arg(long)]
        control_url: Option<String>,
        /// Management API URL.
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

/// Where the root key comes from. Without any of these, it is read from
/// (or generated in) the data directory, and the server warns at every
/// start.
#[derive(clap::Args, Clone)]
struct RootKeyArgs {
    /// File holding the root key (32 bytes, or base64), kept outside the
    /// data directory and its backups. Alternatively set TOKENLESS_ROOT_KEY
    /// to the base64 key.
    #[arg(long, env = "TOKENLESS_ROOT_KEY_FILE", value_name = "PATH")]
    root_key_file: Option<PathBuf>,
    /// Keep the root key in a KMS instead, which unwraps the instance key
    /// once at start.
    ///
    /// The key is one of:
    ///   aws-kms://arn:aws:kms:<region>:<account>:key/<key id>
    ///   gcp-kms://projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>
    ///   azure-kv://<vault>.vault.azure.net/<key name>
    ///   ovh-okms://<region host>/<okms id>/<key id>
    ///   scw-kms://<region>/<key id>
    ///
    /// AWS, Google Cloud and Azure take --kms-credentials-file, or use the
    /// identity of the machine the server runs on. OVHcloud and Scaleway
    /// take --kms-token-file.
    #[arg(
        long,
        env = "TOKENLESS_ROOT_KEY_KMS",
        value_name = "URI",
        conflicts_with = "root_key_file",
        verbatim_doc_comment
    )]
    root_key_kms: Option<String>,
    #[command(flatten)]
    kms: KmsAuthArgs,
}

/// The credential for a KMS key, given by --root-key-kms or --to-kms.
#[derive(clap::Args, Clone)]
struct KmsAuthArgs {
    /// File holding a token for the KMS. OVHcloud: a personal access
    /// token, or a service account's access token. Scaleway: an API key's
    /// secret.
    #[arg(long, env = "TOKENLESS_KMS_TOKEN_FILE", value_name = "PATH")]
    kms_token_file: Option<PathBuf>,
    /// The provider's credentials file. AWS: a shared credentials file.
    /// Google Cloud: a service account key (JSON). Azure: a service
    /// principal (JSON), as `az ad sp create-for-rbac` prints it.
    #[arg(long, env = "TOKENLESS_KMS_CREDENTIALS_FILE", value_name = "PATH")]
    kms_credentials_file: Option<PathBuf>,
    /// OVHcloud: access certificate (PEM), with --kms-client-key, instead
    /// of a token.
    #[arg(
        long,
        env = "TOKENLESS_KMS_CLIENT_CERT",
        value_name = "PATH",
        conflicts_with = "kms_token_file"
    )]
    kms_client_cert: Option<PathBuf>,
    /// The access certificate's private key (PEM).
    #[arg(
        long,
        env = "TOKENLESS_KMS_CLIENT_KEY",
        value_name = "PATH",
        conflicts_with = "kms_token_file"
    )]
    kms_client_key: Option<PathBuf>,
}

impl KmsAuthArgs {
    fn config(&self, uri: &str) -> KmsConfig {
        KmsConfig {
            uri: uri.to_string(),
            token_file: self.kms_token_file.clone(),
            credentials_file: self.kms_credentials_file.clone(),
            client_cert: self.kms_client_cert.clone(),
            client_key: self.kms_client_key.clone(),
        }
    }
}

impl RootKeyArgs {
    fn input(&self) -> Result<Option<RootKeyInput>, CliError> {
        let env_key = std::env::var("TOKENLESS_ROOT_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(Zeroizing::new);
        if let Some(uri) = &self.root_key_kms {
            if env_key.is_some() {
                return Err(broker_server::ServerError::Config {
                    reason: "TOKENLESS_ROOT_KEY is set as well as --root-key-kms; unset one, so it is clear which key opens the data".into(),
                }
                .into());
            }
            return Ok(Some(RootKeyInput::Kms(self.kms.config(uri))));
        }
        Ok(match &self.root_key_file {
            Some(path) => Some(RootKeyInput::File(path.clone())),
            None => env_key.map(RootKeyInput::Value),
        })
    }
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Give an account a new generated password and end its sessions. For
    /// a lost admin password; works while the server is running.
    ResetPassword {
        /// The account to reset.
        #[arg(long, default_value = "admin")]
        username: String,
        /// The server's data directory (the one `serve` uses).
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Database URL, when `serve` uses one.
        #[arg(long)]
        database_url: Option<String>,
        #[command(flatten)]
        key: RootKeyArgs,
    },
    /// Replace the root key. Writes a new key to --out, or uses a KMS key
    /// with --to-kms, and re-wraps the instance key under it; no secret is
    /// re-encrypted. Restart `serve` with the new key afterwards and
    /// destroy the old one. The --kms-* credential flags serve both the
    /// current key and --to-kms.
    #[command(group(clap::ArgGroup::new("new_key").required(true).args(["out", "to_kms"])))]
    RotateRootKey {
        /// Where to write a new local root key; must not exist yet.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Move the root key to this KMS key instead, written as for
        /// --root-key-kms. The key must allow both encrypt and decrypt;
        /// that is checked before anything is written.
        #[arg(long, value_name = "URI")]
        to_kms: Option<String>,
        /// The server's data directory (the one `serve` uses).
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Database URL, when `serve` uses one.
        #[arg(long)]
        database_url: Option<String>,
        /// The current root key.
        #[command(flatten)]
        key: RootKeyArgs,
    },
}

#[derive(Subcommand)]
enum NodeCommand {
    /// Enrol this node with a one-time join token.
    Join {
        /// Node API URL, e.g. https://127.0.0.1:8443
        #[arg(long)]
        control_url: String,
        /// Join token (`cbj1....`) from the UI or API.
        #[arg(long)]
        token: String,
        #[arg(long, default_value = "node")]
        name: String,
        /// Where to store the node identity (mode 0600).
        #[arg(long, default_value = "./node.json")]
        state: PathBuf,
    },
    /// Run the forward proxy.
    Run {
        #[arg(long, default_value = "./node.json")]
        state: PathBuf,
        /// Proxy listener. Keep it on loopback or a private address.
        #[arg(long, default_value = "127.0.0.1:3128")]
        listen: SocketAddr,
        /// Prometheus metrics listener.
        #[arg(long)]
        metrics_listen: Option<SocketAddr>,
        /// MCP gateway listener: MCP clients connect to
        /// http://<this>/mcp/<host>/<path> with a session token as a bearer
        /// token (see `tokenless mcp`). Keep it on loopback or a
        /// private address.
        #[arg(long, default_value = "127.0.0.1:3129")]
        mcp_listen: SocketAddr,
        /// Do not start the MCP gateway.
        #[arg(long)]
        no_mcp_gateway: bool,
        /// Extra PEM file of CAs trusted for upstream TLS (repeatable).
        #[arg(long = "upstream-ca")]
        upstream_ca: Vec<PathBuf>,
        /// Do not trust the public web PKI roots for upstreams.
        #[arg(long)]
        no_public_roots: bool,
        /// On Ctrl-C or SIGTERM, seconds open tunnels get to finish before
        /// they are cut. A second signal cuts them at once.
        #[arg(long, default_value_t = 30)]
        drain_secs: u64,
    },
}

/// Servers log to stdout at `info`. Agent-side commands log to stderr at
/// `warn`, because stdout belongs to the token or to the agent. When
/// `telemetry` sends logs, the same events also go to OpenTelemetry.
fn init_logging(agent_side: bool, telemetry: &Telemetry) {
    let default = if agent_side { "warn" } else { "info" };
    let filter = || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    let writer = if agent_side {
        BoxMakeWriter::new(std::io::stderr)
    } else {
        BoxMakeWriter::new(std::io::stdout)
    };
    let stdout = tracing_subscriber::fmt::layer()
        .json()
        .with_current_span(false)
        .with_writer(writer)
        .with_filter(filter().and(filter_fn(|meta| {
            telemetry::shown_locally(meta.target(), meta.level())
        })));
    tracing_subscriber::registry()
        .with(stdout)
        .with(telemetry.log_layer(filter()))
        .init();
}

/// Starts OpenTelemetry export for the server commands, from the `OTEL_*`
/// variables. Agent-side commands send nothing. A setup failure is
/// returned to be logged once logging is up; the server runs without it.
fn start_telemetry(command: &Command) -> (Telemetry, TelemetrySettings, Option<String>) {
    let node_id;
    let component = match command {
        Command::Serve(_) => Component::ControlPlane,
        Command::Node {
            command: NodeCommand::Run { state, .. },
        } => {
            node_id = NodeIdentity::load(state)
                .ok()
                .map(|i| i.node_id.to_string());
            Component::Proxy {
                node_id: node_id.as_deref(),
            }
        }
        _ => return (Telemetry::default(), TelemetrySettings::default(), None),
    };
    let settings = TelemetrySettings::from_process_env();
    match Telemetry::start(&settings, component) {
        Ok(telemetry) => (telemetry, settings, None),
        Err(e) => (Telemetry::default(), settings, Some(e.to_string())),
    }
}

/// Says what the `OTEL_*` variables turned on, and what was ignored.
fn report_telemetry(telemetry: &Telemetry, settings: &TelemetrySettings, failed: Option<String>) {
    for ignored in &settings.ignored {
        warn!(setting = %ignored, "OpenTelemetry setting ignored");
    }
    if let Some(error) = failed {
        error!(%error, "OpenTelemetry export is off: it could not be set up");
    }
    if telemetry.sends_logs() {
        info!(endpoint = %settings.logs_to, "sending logs to OpenTelemetry");
    }
    if telemetry.sends_metrics() {
        info!(endpoint = %settings.metrics_to, "sending proxy metrics to OpenTelemetry");
    }
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(transparent)]
    Server(#[from] broker_server::ServerError),
    #[error(transparent)]
    DataPlane(#[from] tokenless_dataplane::DataPlaneError),
    #[error(transparent)]
    Launcher(#[from] LauncherError),
    #[error(transparent)]
    Update(#[from] UpdateError),
    #[error("I/O failure while {context}: {source}")]
    Io {
        context: String,
        source: std::io::Error,
    },
}

fn read_cas(
    paths: &[PathBuf],
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, CliError> {
    let mut out = Vec::new();
    for path in paths {
        let pem = std::fs::read_to_string(path).map_err(|e| CliError::Io {
            context: format!("reading CA file {}", path.display()),
            source: e,
        })?;
        out.extend(tokenless_dataplane::tls::certs_from_pem(
            &path.display().to_string(),
            &pem,
        )?);
    }
    Ok(out)
}

#[cfg(not(unix))]
async fn wait_for_shutdown() -> Result<(), CliError> {
    tokio::signal::ctrl_c().await.map_err(|e| CliError::Io {
        context: "waiting for Ctrl-C".into(),
        source: e,
    })
}

async fn serve(args: ServeArgs) -> Result<(), CliError> {
    // Register before the server announces readiness; signals during startup
    // remain pending until startup can shut down its resources cleanly.
    let mut shutdown = setup::Stop::listen()?;
    let data_dir = args.data_dir.clone();
    let mut config = ServerConfig::new(args.data_dir);
    config.root_key = args.key.input()?;
    let key_hint = config.root_key.clone();
    config.database_url = args.database_url;
    config.api_listen = args.api_listen;
    config.node_listen = args.node_listen;
    config.node_api_names = args.node_api_names;
    if !args.no_proxy {
        local_proxy::add_dial_name(&mut config.node_api_names, args.node_listen);
    }
    config.ui_dir = args.ui_dir;
    if let (Some(cert), Some(key)) = (args.api_tls_cert, args.api_tls_key) {
        config.api_tls = Some(broker_server::api_tls::ApiTlsFiles { cert, key });
    }
    config.control.lease_secs = args.lease_secs.max(3);
    config.validation_extra_roots = read_cas(&args.validation_ca)?;
    config.credential_tests = !args.no_credential_tests;
    let running = Server::start(config).await?;
    if let Some(admin) = &running.initial_admin {
        // Printed to the terminal, not the structured log, so it is not
        // shipped to log aggregation. Only its hash is stored.
        print_credentials(
            "Created the first admin. Save these now: the password is shown only once.",
            admin,
        );
        eprintln!(
            "  Lost it? On this host: tokenless admin reset-password --data-dir {}{}",
            data_dir.display(),
            match &key_hint {
                Some(RootKeyInput::File(path)) => format!(" --root-key-file {}", path.display()),
                Some(RootKeyInput::Value(_)) => " (with TOKENLESS_ROOT_KEY set)".into(),
                Some(RootKeyInput::Kms(kms)) => format!(
                    " --root-key-kms {} (with the same KMS credential, if you gave one)",
                    kms.uri
                ),
                None => String::new(),
            }
        );
        eprintln!();
        eprintln!(
            "  Sign in at {}://{}/ or with: tokenless login",
            if running.api_tls { "https" } else { "http" },
            sign_in_addr(running.api_addr)
        );
        eprintln!();
    }
    if let Some(path) = &running.root_key_in_data_dir {
        eprintln!(
            "  The root key is in the data directory ({}): a copy of the directory decrypts every secret.",
            path.display()
        );
        eprintln!("  Move it out and start with --root-key-file <path> or TOKENLESS_ROOT_KEY.");
        eprintln!();
    }
    let stop = async { Ok::<_, CliError>(shutdown.signalled().await) };
    tokio::pin!(stop);
    let proxy = if args.no_proxy {
        None
    } else {
        let config = LocalProxyConfig {
            listen: args.proxy_listen,
            mcp_listen: Some(args.proxy_mcp_listen),
            ..LocalProxyConfig::new(&data_dir)
        };
        let started = tokio::select! {
            started = local_proxy::start(&running.control, running.node_addr, config) => started,
            signal = &mut stop => {
                let signal = signal?;
                info!(signal, "shutting down");
                running.shutdown();
                return Ok(());
            }
        };
        match started {
            Ok(proxy) => Some(proxy),
            Err(e) => {
                // The server is still useful without it: say why, and go on.
                warn!(error = %e, "built-in proxy not started");
                eprintln!("  No built-in proxy: {e}");
                eprintln!();
                None
            }
        }
    };
    if let Some(proxy) = &proxy {
        eprintln!(
            "  Proxy for agents on this machine: {}. Run one through it with: {}",
            proxy.listen,
            run_hint(proxy.listen)
        );
        if !proxy.ready {
            eprintln!("  It has no policy from this server yet and refuses traffic until it does.");
        }
        eprintln!("  (Proxies on other machines instead? Start with --no-proxy, or set TOKENLESS_NO_BUILTIN_PROXY=1.)");
        eprintln!();
    }
    let signal = stop.await?;
    info!(signal, "shutting down");
    if let Some(proxy) = proxy {
        proxy.shutdown(LOCAL_PROXY_DRAIN).await;
    }
    running.shutdown();
    Ok(())
}

/// The command that runs an agent through the built-in proxy: `--proxy`
/// only when it is not where `tokenless run` looks by default.
fn run_hint(listen: SocketAddr) -> String {
    if listen == SocketAddr::from(([127, 0, 0, 1], 3128)) {
        "tokenless run -- <agent>".into()
    } else {
        format!("tokenless run --proxy {listen} -- <agent>")
    }
}

/// How long agents' open tunnels get to finish when `serve` stops.
const LOCAL_PROXY_DRAIN: Duration = Duration::from_secs(10);

/// An address to sign in at: a wildcard listener (`0.0.0.0`, `::`, as in
/// the container image) is reachable on loopback from this host.
fn sign_in_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    if addr.ip().is_unspecified() {
        let loopback = match addr {
            std::net::SocketAddr::V4(_) => std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST),
            std::net::SocketAddr::V6(_) => std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
        };
        std::net::SocketAddr::new(loopback, addr.port())
    } else {
        addr
    }
}

/// Hidden prompts on the terminal, never echoed or logged.
struct TerminalPrompter;

impl Prompter for TerminalPrompter {
    fn secret(&self, label: &str) -> Result<Zeroizing<String>, LauncherError> {
        rpassword::prompt_password(format!("{label}: "))
            .map(|v| Zeroizing::new(v.trim_end_matches(['\r', '\n']).to_string()))
            .map_err(|e| no_terminal(label, e))
    }
}

/// Why a prompt failed. Without a terminal (an agent or a script ran the
/// command) it says how to get past the prompt instead.
fn no_terminal(label: &str, e: std::io::Error) -> LauncherError {
    let terminal = std::fs::File::open(if cfg!(windows) { "CONIN$" } else { "/dev/tty" }).is_ok();
    if terminal {
        return LauncherError::io(format!("reading {label} from the terminal"))(e);
    }
    LauncherError::config(format!(
        "this needs {label}, and there is no terminal to type it in. Run tokenless login --manage in a terminal (a sign-in also confirms it is you for a few minutes), then run this again; for a credential, pass --secret-file or --web instead"
    ))
}

/// The username from the terminal.
fn ask_username() -> Result<String, CliError> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return Err(
            LauncherError::config("pass --username: there is no terminal to ask for it").into(),
        );
    }
    eprint!("Username: ");
    std::io::stderr()
        .flush()
        .map_err(LauncherError::io("asking for the username"))?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(LauncherError::io("reading the username"))?;
    let username = line.trim().to_string();
    if username.is_empty() {
        return Err(LauncherError::config("no username given").into());
    }
    Ok(username)
}

async fn login(
    server: String,
    username: Option<String>,
    manage: bool,
    sso: Option<String>,
    no_browser: bool,
) -> Result<ExitCode, CliError> {
    let prompter = TerminalPrompter;
    let purpose = if manage {
        account::SignInFor::Manage
    } else {
        account::SignInFor::Launch
    };
    let session = if let Some(provider) = sso {
        let flow = account::begin_browser_sign_in(&server, &provider, purpose).await?;
        say(format_args!(
            "Confirm code {} in your browser. Open: {}",
            flow.confirmation, flow.url
        ));
        if !no_browser {
            setup::open_with_system(&flow.url, false);
        }
        flow.wait().await?
    } else {
        let username = match username {
            Some(username) => username,
            None => ask_username()?,
        };
        let password = prompter.secret(&format!("Password for {username}"))?;
        let session = match account::sign_in(&server, &username, &password, None, purpose).await? {
            SignIn::Done(session) => session,
            SignIn::CodeNeeded => {
                let code = prompter.secret("Authenticator code")?;
                match account::sign_in(&server, &username, &password, Some(&code), purpose).await? {
                    SignIn::Done(session) => session,
                    SignIn::CodeNeeded => {
                        return Err(LauncherError::config(
                            "the authenticator code was not accepted",
                        )
                        .into())
                    }
                }
            }
        };
        session
    };
    let stored = SessionStore::system().store(&session)?;
    let until = session.expires_at.format("%Y-%m-%d %H:%M UTC").to_string();
    let file = match &stored {
        Stored::Keychain => None,
        Stored::File { path, reason } => Some((path.display().to_string(), reason.to_string())),
    };
    say(messages::signed_in(
        &session.server,
        &session.username,
        &until,
        session.manage,
        file.as_ref().map(|(p, r)| (p.as_str(), r.as_str())),
    ));
    offer_skill();
    Ok(ExitCode::SUCCESS)
}

/// [`skill::missing_hint`] from where `run` was started.
fn skill_hint(program: &str) -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let home = home_dir();
    skill::missing_hint(program, &cwd, home.as_deref())
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// After signing in at a terminal, offers to install the skill when an agent
/// is set up here (Claude Code, Codex) and finds no copy. Declining changes
/// nothing, and a failed install doesn't undo the sign-in.
fn offer_skill() {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return;
    };
    let Some(home) = home_dir() else {
        return;
    };
    let agents = skill::install_offer(&cwd, Some(&home));
    if agents.is_empty() {
        return;
    }
    let names: Vec<&str> = agents.iter().map(|a| a.name()).collect();
    let question = format!(
        "tokenless: install the agent skill for {} (in ~/.agents/skills, as npx skills does)?",
        names.join(" and ")
    );
    match skill::ask_yes(
        &question,
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
    ) {
        Ok(true) => {
            let (placed, failed) = skill::install_offered(&home, &agents);
            for p in &placed {
                say(skill_installed(p, "tokenless skill --install --force"));
            }
            for e in failed {
                say(format_args!("the skill was not installed everywhere: {e}"));
            }
        }
        Ok(false) => say("skipped; install it later with: tokenless skill --install"),
        Err(e) => say(format_args!("the skill was not installed: {e}")),
    }
}

async fn logout(server: String) -> Result<ExitCode, CliError> {
    let prompter = TerminalPrompter;
    let store = SessionStore::system();
    // Both sign-ins: `open` takes the --manage one first, then the one
    // `run` uses. Ending each on the server is best effort; the keychain
    // entries go either way.
    let mut removed = false;
    let mut ended = None;
    for _ in 0..2 {
        let Ok(client) = ConsoleClient::open(&store, &server, &prompter) else {
            break;
        };
        if let Err(e) = client.logout().await {
            ended.get_or_insert(e);
        }
        removed |= store.delete(&client.session().key())?;
    }
    let server = server.trim().trim_end_matches('/');
    // Ended ones too.
    removed |= store.delete(server)?;
    removed |= store.delete(&account::manage_key(server))?;
    match (removed, ended) {
        (false, _) => say(format_args!("not signed in to {server}")),
        (true, None) => say("signed out"),
        (true, Some(e)) => say(format_args!(
            "signed out here, but {server} could not end the session, which stays valid until it expires: {e}"
        )),
    }
    Ok(ExitCode::SUCCESS)
}

/// The template's credential fields, from the terminal without echo, or
/// from piped input when the template has a single field.
fn read_fields(
    template: &tokenless_control::model::StoredTemplate,
    prompter: &dyn Prompter,
) -> Result<BTreeMap<String, Zeroizing<String>>, CliError> {
    use std::io::{IsTerminal, Read};
    let fields = &template.template.credential_fields;
    let mut out = BTreeMap::new();
    if !std::io::stdin().is_terminal() {
        let [only] = fields.as_slice() else {
            return Err(LauncherError::config(format!(
                "template '{}' has {} credential fields; run this in a terminal to be asked for each, or use --secret-file or --web",
                template.template.id,
                fields.len()
            ))
            .into());
        };
        let mut value = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut value)
            .map_err(|e| CliError::Io {
                context: "reading the credential from standard input".into(),
                source: e,
            })?;
        let value = Zeroizing::new(value.trim().to_string());
        if value.is_empty() {
            return Err(
                LauncherError::config("standard input was empty; pipe the credential in, or let the person enter it with --secret-file or --web").into(),
            );
        }
        out.insert(only.name.clone(), value);
        return Ok(out);
    }
    for field in fields {
        let label = if field.required {
            field.label.clone()
        } else {
            format!("{} (optional, Enter to skip)", field.label)
        };
        let value = prompter.secret(&label)?;
        let value = Zeroizing::new(value.trim().to_string());
        if value.is_empty() {
            if field.required {
                return Err(LauncherError::config(format!("{} is required", field.label)).into());
            }
            continue;
        }
        out.insert(field.name.clone(), value);
    }
    Ok(out)
}

fn parse_service_host(value: &str) -> Result<String, String> {
    tokenless_core::host::HostPattern::parse(value)
        .map(|host| host.to_string())
        .map_err(|_| "expected a host name or host pattern with an optional port".to_string())
}

async fn service(command: ServiceCommand) -> Result<ExitCode, CliError> {
    match command {
        ServiceCommand::Add {
            template,
            vault,
            bundle,
            name,
            hosts,
            read_only,
            secret_file,
            web,
            open,
            wait,
            no_wait,
            json,
            server,
        } => {
            let source = match (web, secret_file) {
                (true, _) => setup::Source::Web { open },
                (false, Some(path)) => setup::Source::File {
                    path: PathBuf::from(path),
                    open,
                },
                (false, None) => setup::Source::Terminal,
            };
            setup::add_service(setup::AddArgs {
                template,
                vault,
                bundle,
                name,
                hosts,
                read_only,
                server,
                source,
                wait: (!no_wait).then_some(wait),
                json,
            })
            .await
        }
        ServiceCommand::Templates {
            query,
            json,
            server,
        } => setup::templates_command(query, json, server).await,
        ServiceCommand::Test {
            service,
            vault,
            json,
            server,
        } => {
            setup::test_service(setup::TestArgs {
                service,
                vault,
                server,
                json,
            })
            .await
        }
        ServiceCommand::List {
            vault,
            json,
            server,
        } => list::services(vault, json, server).await,
    }
}

async fn proxy(command: ProxyCommand) -> Result<ExitCode, CliError> {
    match command {
        ProxyCommand::List { json, server } => list::proxies(json, server).await,
        ProxyCommand::Add {
            name,
            state,
            control_url,
            server,
        } => {
            let prompter = TerminalPrompter;
            let client = ConsoleClient::open(&SessionStore::system(), &server, &prompter)?;
            let control_url = match control_url {
                Some(url) => url,
                None => account::default_control_url(&server)?,
            };
            let join = client.create_join_token().await?;
            let identity = enroll(&control_url, &join.token, &name).await?;
            identity.save(&state)?;
            say(messages::enrolled(&name, &state.display().to_string()));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_credentials(heading: &str, creds: &broker_server::GeneratedCredentials) {
    eprintln!();
    eprintln!("  {heading}");
    eprintln!();
    eprintln!("    Username  {}", creds.username);
    eprintln!("    Password  {}", creds.password.as_str());
    eprintln!();
    eprintln!("  Keep them in a password manager. Change the password from Account in");
    eprintln!("  the console.");
}

async fn admin(command: AdminCommand) -> Result<(), CliError> {
    match command {
        AdminCommand::ResetPassword {
            username,
            data_dir,
            database_url,
            key,
        } => {
            let mut config = ServerConfig::new(data_dir);
            config.database_url = database_url;
            config.root_key = key.input()?;
            let creds = broker_server::reset_password(&config, &username).await?;
            print_credentials(
                "Password reset. Save it now: it is shown only once. Every session of this account has ended.",
                &creds,
            );
            eprintln!();
            Ok(())
        }
        AdminCommand::RotateRootKey {
            out,
            to_kms,
            data_dir,
            database_url,
            key,
        } => {
            let mut config = ServerConfig::new(data_dir);
            config.database_url = database_url;
            config.root_key = key.input()?;
            let (new, restart) = match (out, to_kms) {
                (Some(path), _) => {
                    let restart = format!("--root-key-file {}", path.display());
                    (NewRootKey::File(path), restart)
                }
                (None, Some(uri)) => {
                    let restart = format!(
                        "--root-key-kms {uri} (with the same KMS credential, if you gave one)"
                    );
                    (NewRootKey::Kms(key.kms.config(&uri)), restart)
                }
                (None, None) => {
                    return Err(broker_server::ServerError::Config {
                        reason: "give --out <path> or --to-kms <uri>".into(),
                    }
                    .into())
                }
            };
            broker_server::rotate_root_key(&config, &new).await?;
            eprintln!();
            match &new {
                NewRootKey::File(path) => {
                    eprintln!("  New root key written to {}.", path.display())
                }
                NewRootKey::Kms(kms) => eprintln!("  The root key is now {}.", kms.uri),
            }
            eprintln!();
            eprintln!("  Restart the server with: tokenless serve {restart} ...");
            eprintln!("  Only the instance key was re-wrapped: the old key still opens copies of the data");
            eprintln!(
                "  made before now, and through them the secrets added later. Destroy it and every"
            );
            eprintln!("  backup that holds it; if it may have leaked, rotate the stored secrets.");
            eprintln!();
            Ok(())
        }
    }
}

/// How a command stopped. Told to stop at once, the process leaves the
/// OpenTelemetry data still queued unsent rather than wait on the collector.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stopped {
    Normally,
    AtOnce,
}

async fn node(command: NodeCommand, telemetry: &Telemetry) -> Result<Stopped, CliError> {
    match command {
        NodeCommand::Join {
            control_url,
            token,
            name,
            state,
        } => {
            let identity = enroll(&control_url, &token, &name).await?;
            identity.save(&state)?;
            info!(node_id = %identity.node_id, state = %state.display(), "node enrolled");
            say(messages::enrolled(&name, &state.display().to_string()));
            Ok(Stopped::Normally)
        }
        NodeCommand::Run {
            state,
            listen,
            metrics_listen,
            mcp_listen,
            no_mcp_gateway,
            upstream_ca,
            no_public_roots,
            drain_secs,
        } => {
            let identity = NodeIdentity::load(&state)?;
            let extra = read_cas(&upstream_ca)?;
            let config = DataPlaneConfig {
                listen,
                metrics_listen,
                mcp_listen: (!no_mcp_gateway).then_some(mcp_listen),
                use_public_roots: !no_public_roots,
                extra_upstream_roots: extra,
                state_path: Some(state),
                ..DataPlaneConfig::default()
            };
            let dp = DataPlane::start(config, identity).await?;
            telemetry.watch_proxy(dp.metrics());
            let signal = stop_signal().await?;
            info!(signal, drain_secs, "shutting down; open tunnels may finish");
            let report = tokio::select! {
                report = dp.shutdown(Duration::from_secs(drain_secs)) => report,
                _ = stop_signal() => {
                    warn!("second stop signal: stopping without draining");
                    return Ok(Stopped::AtOnce);
                }
            };
            if !report.clean() {
                warn!(
                    cut_connections = report.cut_connections,
                    unshipped_audit_events = report.unshipped_audit_events,
                    "node stopped with traffic cut or audit events unshipped"
                );
            }
            Ok(Stopped::Normally)
        }
    }
}

async fn bundle_key(command: BundleKeyCommand) -> Result<ExitCode, CliError> {
    match command {
        BundleKeyCommand::Add {
            bundle,
            vault,
            name,
            ttl,
            request_limit,
            proxy,
            labels,
            expires_in_days,
            server,
        } => {
            keys::add(keys::AddKey {
                bundle,
                vault,
                name,
                ttl,
                request_limit,
                proxy,
                labels,
                expires_in_days,
                server,
            })
            .await
        }
        BundleKeyCommand::List {
            vault,
            bundle,
            json,
            server,
        } => keys::list(vault, bundle, json, server).await,
        BundleKeyCommand::Revoke { key, vault, server } => keys::revoke(key, vault, server).await,
    }
}

// ----- agent side -----------------------------------------------------

fn read_api_key(args: &BrokerArgs) -> Result<Option<Zeroizing<String>>, CliError> {
    if let Some(path) = &args.api_key_file {
        let key = std::fs::read_to_string(path).map_err(|e| CliError::Io {
            context: format!("reading the API key file {}", path.display()),
            source: e,
        })?;
        return Ok(Some(Zeroizing::new(key.trim().to_string())));
    }
    Ok(std::env::var("TOKENLESS_API_KEY")
        .ok()
        .map(|k| Zeroizing::new(k.trim().to_string()))
        .filter(|k| !k.is_empty()))
}

/// An API key when one is given; otherwise the session of `tokenless login
/// --manage` for this server, or else that of `tokenless login`.
fn client(args: &BrokerArgs) -> Result<Arc<ApiClient>, CliError> {
    signed_in_client(args, &SessionStore::system(), true)
}

/// The client `run` and `session start` use. A given session token needs no
/// sign-in: it authenticates its own calls and the CA download is public. So
/// with one, neither the API key nor the `tokenless login` session is read,
/// and the OS keychain stays closed (macOS asks to unlock it again for each
/// new build of the binary).
fn launcher_client(
    args: &BrokerArgs,
    given: bool,
    saved: &dyn SessionVault,
) -> Result<Arc<ApiClient>, CliError> {
    if given {
        return Ok(Arc::new(ApiClient::new(&args.server, None)?));
    }
    // Never the --manage sign-in: what an agent's machine keeps for `run`
    // can only start sessions.
    signed_in_client(args, saved, false)
}

fn signed_in_client(
    args: &BrokerArgs,
    saved: &dyn SessionVault,
    manage_first: bool,
) -> Result<Arc<ApiClient>, CliError> {
    let credentials = match read_api_key(args)? {
        Some(key) => Some(Credentials::ApiKey(key)),
        None => {
            let server = args.server.trim().trim_end_matches('/');
            let live = |s: &account::SavedSession| s.expires_at > chrono::Utc::now();
            let manage = manage_first
                .then(|| saved.load(&account::manage_key(server)).ok().flatten())
                .flatten()
                .filter(live);
            // A session store that cannot be read is the same as not signed
            // in: the error then says how to authenticate.
            let session = match manage {
                Some(m) => Ok(Some(m)),
                None => saved.load(server).map(|s| s.filter(live)),
            };
            match session {
                Ok(Some(saved)) => Some(Credentials::Session {
                    token: Zeroizing::new(saved.token),
                    csrf_token: saved.csrf_token,
                }),
                Ok(_) => None,
                Err(e) => {
                    tracing::debug!(error = %e, "no saved session");
                    None
                }
            }
        }
    };
    Ok(Arc::new(ApiClient::new(&args.server, credentials)?))
}

/// How long each session `run` mints lasts when --ttl is not given.
const DEFAULT_RUN_TTL: &str = "15m";

/// `run` and `session start` either mint a session or adopt one, so with
/// neither a bundle nor a session they name both ways.
fn bundle_or_session(args: &MintArgs) -> Result<(), CliError> {
    if args.bundle.is_none() {
        return Err(LauncherError::config(
            "say which access bundle to mint the session from with --bundle (or TOKENLESS_BUNDLE), or set TOKENLESS_SESSION_TOKEN to a session you already have",
        )
        .into());
    }
    mint_request(args, &[]).map(|_| ())
}

fn mint_request(args: &MintArgs, extra: &[(&str, String)]) -> Result<MintRequest, CliError> {
    let Some(bundle) = args.bundle.clone() else {
        return Err(LauncherError::config(
            "say which access bundle to mint the session from with --bundle (or TOKENLESS_BUNDLE)",
        )
        .into());
    };
    // The broker enforces its own cap (Settings → Session lifetime) and
    // names it in the error; the session port renews, so short is fine.
    let ttl_secs = parse_duration_secs(args.ttl.as_deref().unwrap_or(DEFAULT_RUN_TTL))?;
    let mut labels = BTreeMap::new();
    for raw in &args.labels {
        let (k, v) = parse_label(raw)?;
        labels.insert(k, v);
    }
    if let Some(name) = &args.name {
        labels.insert("name".to_string(), name.trim().to_string());
    }
    for (k, v) in extra {
        labels.entry((*k).to_string()).or_insert_with(|| v.clone());
    }
    Ok(MintRequest {
        bundle,
        ttl_secs,
        longest: false,
        request_limit: args.request_limit,
        labels,
        renews: None,
    })
}

/// A session token handed over (`--session-token-file`, or
/// TOKENLESS_SESSION_TOKEN when no bundle is given), or `None` to mint one.
/// A bundle and a token together are refused rather than guessed between,
/// and so are the flags that shape a new session: a given one keeps the
/// lifetime, request limit and labels it was created with.
fn given_session(
    mint: &MintArgs,
    given: &GivenSessionArgs,
    from_env: Option<Zeroizing<String>>,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let token = if let Some(path) = &given.session_token_file {
        read_token_file(path)?
    } else {
        let Some(token) = from_env else {
            return Ok(None);
        };
        if let Some(bundle) = &mint.bundle {
            return Err(LauncherError::config(format!(
                "both a bundle to mint a session from ('{bundle}') and TOKENLESS_SESSION_TOKEN are set; unset one"
            ))
            .into());
        }
        Zeroizing::new(token.trim().to_string())
    };
    let shaping: Vec<&str> = [
        ("--ttl", mint.ttl.is_some()),
        ("--request-limit", mint.request_limit.is_some()),
        ("--name", mint.name.is_some()),
        ("--label", !mint.labels.is_empty()),
    ]
    .into_iter()
    .filter_map(|(flag, set)| set.then_some(flag))
    .collect();
    if !shaping.is_empty() {
        return Err(LauncherError::config(format!(
            "{} only apply to a session minted with --bundle; a given session token keeps the lifetime, request limit and labels it was created with (create a new session to change them)",
            shaping.join(", ")
        ))
        .into());
    }
    Ok(Some(token))
}

fn read_token_file(path: &std::path::Path) -> Result<Zeroizing<String>, CliError> {
    use std::io::Read;
    use tokenless_core::session::MAX_TOKEN_LEN;

    let io = |source| CliError::Io {
        context: format!("reading the session token file {}", path.display()),
        source,
    };
    // Allow a terminal CRLF, and read one extra byte to distinguish overflow from EOF.
    let max_file = MAX_TOKEN_LEN + 2;
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .map_err(io)?
        .take((max_file + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() > max_file {
        return Err(
            LauncherError::config(format!("session token file exceeds {max_file} bytes")).into(),
        );
    }
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| LauncherError::config("session token file must contain UTF-8 text"))?
        .trim();
    if token.len() > MAX_TOKEN_LEN {
        return Err(
            LauncherError::config(format!("session token exceeds {MAX_TOKEN_LEN} bytes")).into(),
        );
    }
    Ok(Zeroizing::new(token.to_owned()))
}

/// The session behind a session port: the one handed over, or a new one
/// minted from the bundle and renewed.
async fn open_session(
    client: &Arc<ApiClient>,
    mint: &MintArgs,
    given: Option<Zeroizing<String>>,
    labels: &[(&str, String)],
) -> Result<LiveSession, CliError> {
    if let Some(token) = given {
        return Ok(LiveSession::adopt(client.clone(), &token).await?);
    }
    let request = mint_request(mint, labels)?;
    let vault = client.resolve_vault(mint.vault.as_deref()).await?;
    Ok(LiveSession::start(client.clone(), vault, request).await?)
}

/// A fresh password for the session port, unless it was turned off.
fn port_password(port: &PortArgs) -> Option<PortPassword> {
    (!port.no_port_password).then(PortPassword::generate)
}

/// Downloads the interception CA, checks a pinned fingerprint and writes
/// the agent's trust files into `dir`.
async fn prepare_trust(
    client: &ApiClient,
    port: &PortArgs,
    dir: &std::path::Path,
) -> Result<(TrustFiles, String), CliError> {
    let (pem, url) = client.interception_ca().await?;
    let actual = fingerprint(&pem)?;
    if let Some(expected) = &port.ca_fingerprint {
        if !fingerprints_match(expected, &actual) {
            return Err(LauncherError::CaMismatch {
                url,
                expected: expected.clone(),
                actual,
            }
            .into());
        }
    }
    let files = write_trust_files(dir, &pem, port.trust_base.as_deref())?;
    if files.base.is_none() {
        say("no system root bundle found, so HTTPS to hosts outside the bundle may fail; pass --trust-base <roots.pem>");
    }
    Ok((files, actual))
}

fn private_dir() -> Result<tempfile::TempDir, CliError> {
    // tempfile creates the directory with mode 0700.
    tempfile::Builder::new()
        .prefix("tokenless-")
        .tempdir()
        .map_err(|e| CliError::Io {
            context: "creating a private directory for the trust files".into(),
            source: e,
        })
}

/// Ctrl-C or, on Unix, SIGTERM.
async fn stop_signal() -> Result<&'static str, CliError> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).map_err(|e| CliError::Io {
            context: "listening for SIGTERM".into(),
            source: e,
        })?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r.map(|()| "SIGINT").map_err(|e| CliError::Io { context: "waiting for Ctrl-C".into(), source: e }),
            _ = term.recv() => Ok("SIGTERM"),
        }
    }
    #[cfg(not(unix))]
    {
        wait_for_shutdown().await.map(|()| "Ctrl-C")
    }
}

#[derive(Serialize)]
struct CreatedSession<'a> {
    token: &'a str,
    session: &'a tokenless_control::model::ProxySession,
}

async fn session(command: SessionCommand, verbose: bool) -> Result<ExitCode, CliError> {
    match command {
        SessionCommand::List {
            vault,
            bundle,
            all,
            limit,
            json,
            server,
        } => list::sessions(vault, bundle, all, limit, json, server).await,
        SessionCommand::Create { mint, json } => {
            // A missing bundle fails before any network call.
            let request = mint_request(&mint, &[])?;
            let client = launcher_client(&mint.broker, false, &SessionStore::system())?;
            let vault = client.resolve_vault(mint.vault.as_deref()).await?;
            let minted = client.mint(&vault, &request).await?;
            if json {
                let out = serde_json::to_string_pretty(&CreatedSession {
                    token: &minted.token,
                    session: &minted.session,
                })
                .map_err(|e| LauncherError::config(format!("encoding the session as JSON: {e}")))?;
                println!("{out}");
            } else {
                println!("{}", minted.token);
            }
            detail(verbose, || {
                format!(
                    "session {} expires at {}",
                    minted.session.id,
                    minted.session.expires_at.to_rfc3339()
                )
            });
            Ok(ExitCode::SUCCESS)
        }
        SessionCommand::Info { broker, json } => {
            let client = ApiClient::new(&broker.server, None)?;
            let port = std::env::var("TOKENLESS_PROXY")
                .ok()
                .filter(|p| !p.trim().is_empty());
            let found = match port {
                Some(port) => client.port_services(&port).await?,
                None => {
                    let token = session_token_from_env()?;
                    let discovery = client.discover(&token).await?;
                    PortServices {
                        bundle: discovery.session.bundle.map(|b| b.name),
                        services: discovery.services,
                    }
                }
            };
            if json {
                let out = serde_json::to_string_pretty(&found).map_err(|e| {
                    LauncherError::config(format!("encoding the services as JSON: {e}"))
                })?;
                println!("{out}");
            } else {
                print!("{}", describe_services(&found));
            }
            Ok(ExitCode::SUCCESS)
        }
        SessionCommand::Revoke {
            broker,
            id,
            session_token_file,
        } => {
            let session = match id {
                Some(id) => client(&broker)?.revoke_by_id(&id).await?,
                None => {
                    // A session ends itself with its own token, so no
                    // sign-in is read (and no keychain is opened).
                    let token = match &session_token_file {
                        Some(path) => read_token_file(path)?,
                        None => session_token_from_env()?,
                    };
                    ApiClient::new(&broker.server, None)?
                        .revoke_self(&token)
                        .await?
                }
            };
            detail(verbose, || format!("session {} ended", session.id));
            Ok(ExitCode::SUCCESS)
        }
        SessionCommand::Start {
            mint,
            given,
            port,
            listen,
            env_file,
        } => {
            let given = given_session(&mint, &given, session_token_from_env().ok())?;
            if given.is_none() {
                bundle_or_session(&mint)?;
            }
            check_listen(listen)?;
            check_proxy(&port.proxy).await?;
            let client = launcher_client(&mint.broker, given.is_some(), &SessionStore::system())?;
            let dir = private_dir()?;
            let (trust, ca) = prepare_trust(&client, &port, dir.path()).await?;
            let live = open_session(&client, &mint, given, &[]).await?;
            let session_port = match SessionPort::start(
                listen,
                &port.proxy,
                live.auth.clone(),
                live.listing(),
                port_password(&port),
            )
            .await
            {
                Ok(p) => p,
                Err(e) => {
                    live.end().await;
                    return Err(e.into());
                }
            };
            let exports: String = agent_env(&session_port.url(), &trust)
                .into_iter()
                .chain(placeholder_env(&live.services))
                .map(|(k, v)| format!("export {k}={}\n", shell_quote(&v)))
                .collect();
            if let Some(path) = &env_file {
                if let Err(e) = write_private(path, &exports) {
                    session_port.stop();
                    live.end().await;
                    return Err(e);
                }
            }
            let current = live.current.load();
            detail(verbose, || {
                format!(
                    "session port {} relays to the proxy at {} (session {}, renewed before {}). Interception CA {ca}",
                    session_port.addr,
                    port.proxy,
                    current.id,
                    current.expires_at.to_rfc3339()
                )
            });
            // The one line a person needs: what the exports are for and how
            // it ends. The exports themselves go to standard output.
            say(format_args!(
                "session port open for bundle '{}'; point agents at it with these exports{}. Ctrl-C ends it",
                bundle_name(&live),
                env_file
                    .as_ref()
                    .map(|p| format!(" (also in {})", p.display()))
                    .unwrap_or_default()
            ));
            print!("{exports}");
            let signal = stop_signal().await?;
            session_port.stop();
            let ended = live.end().await;
            detail(verbose, || format!("{signal}, ended {ended} session(s)"));
            if let Some(path) = &env_file {
                let _ = std::fs::remove_file(path);
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The bundle a session was minted from, for messages.
fn bundle_name(live: &LiveSession) -> String {
    live.current
        .load()
        .bundle
        .as_ref()
        .map(|b| b.name.clone())
        .unwrap_or_else(|| "(chosen rules)".to_string())
}

fn session_token_from_env() -> Result<Zeroizing<String>, CliError> {
    std::env::var("TOKENLESS_SESSION_TOKEN")
        .ok()
        .map(Zeroizing::new)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            LauncherError::config(
                "set TOKENLESS_SESSION_TOKEN to the session's token (or run this behind a session port, which sets TOKENLESS_PROXY)",
            )
            .into()
        })
}

/// A readable summary of what a session reaches.
async fn mcp_command(args: McpArgs) -> Result<ExitCode, CliError> {
    use broker_server::launcher::mcp::{claude_command, client_json, endpoints};
    let gateway = args.gateway.trim().trim_end_matches('/').to_string();
    if !gateway.starts_with("http://") && !gateway.starts_with("https://") {
        return Err(LauncherError::config(format!(
            "--gateway '{gateway}' must start with http:// (the node serves it as `node run --mcp-listen`)"
        ))
        .into());
    }
    let mut labels = BTreeMap::new();
    for raw in &args.labels {
        let (k, v) = parse_label(raw)?;
        labels.insert(k, v);
    }
    labels
        .entry("client".to_string())
        .or_insert_with(|| "mcp".to_string());
    let request = MintRequest {
        bundle: args.bundle.clone(),
        ttl_secs: match &args.ttl {
            Some(ttl) => parse_duration_secs(ttl)?,
            None => 0,
        },
        longest: args.ttl.is_none(),
        request_limit: None,
        labels,
        renews: None,
    };
    let client = launcher_client(&args.broker, false, &SessionStore::system())?;
    let vault = client.resolve_vault(args.vault.as_deref()).await?;
    let minted = client.mint(&vault, &request).await?;
    let discovery = client.discover(&minted.token).await?;
    let found = endpoints(&discovery.services, &gateway);
    if found.is_empty() {
        // A token for nothing would only be one more thing to revoke.
        let _ = client.revoke_self(&minted.token).await;
        return Err(LauncherError::config(format!(
            "access bundle '{}' has no enabled MCP service; add one (GitHub MCP, Custom MCP server, ...) on the bundle's page, then run this again",
            args.bundle
        ))
        .into());
    }
    match args.format {
        McpFormat::Claude => {
            for e in &found {
                println!("# {} ({})", e.service, e.credential);
                println!("{}\n", claude_command(e, &minted.token));
            }
        }
        McpFormat::Json => {
            let out = client_json(&found, &minted.token).map_err(|e| {
                LauncherError::config(format!("encoding the MCP client configuration: {e}"))
            })?;
            println!("{out}");
        }
    }
    say(messages::mcp_token(
        &minted
            .session
            .expires_at
            .format("%Y-%m-%d %H:%M UTC")
            .to_string(),
        &minted.session.id.to_string(),
        &gateway,
    ));
    Ok(ExitCode::SUCCESS)
}

fn describe_services(found: &PortServices) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    match &found.bundle {
        Some(bundle) => {
            let _ = writeln!(out, "Access bundle: {bundle}");
        }
        None => {
            let _ = writeln!(out, "Session minted from individual rules");
        }
    }
    if found.services.is_empty() {
        let _ = writeln!(out, "This session reaches no services.");
    }
    for s in &found.services {
        let state = if s.enabled {
            ""
        } else {
            " (disabled: no credential is added)"
        };
        let _ = writeln!(out, "\n{} — {}{state}", s.service, s.credential);
        let _ = writeln!(out, "  hosts:   {}", s.hosts.join(", "));
        let _ = writeln!(
            out,
            "  allowed: {} {}",
            s.methods.join(","),
            s.paths.join(" ")
        );
        // What a request sends in `Tokenless-Rule` to pick this service
        // when another on the same host matches it as well.
        let _ = writeln!(out, "  rule:    {} ({})", s.rule_id, s.rule);
        for p in &s.placeholders {
            let _ = writeln!(out, "  {}", inject::reference(s, p));
            let places: Vec<&str> = p.locations.iter().map(|l| l.as_str()).collect();
            let env = p
                .env
                .as_ref()
                .map(|e| format!(" (exported as {e})"))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "    send {} in the {} and the proxy puts the real value there{env}",
                p.placeholder,
                places.join(", ")
            );
        }
    }
    out
}

fn write_private(path: &std::path::Path, contents: &str) -> Result<(), CliError> {
    let io = |e| CliError::Io {
        context: format!("writing {}", path.display()),
        source: e,
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    options
        .open(path)
        .and_then(|mut f| f.write_all(contents.as_bytes()))
        .map_err(io)
}

/// The exit code a shell would report for the child.
fn exit_code(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return ExitCode::from(u8::try_from(128 + sig).unwrap_or(1));
        }
    }
    ExitCode::FAILURE
}

/// Asks the child to stop the way a service manager would. `kill(1)` is
/// used because the workspace forbids `unsafe`, which `libc::kill` needs.
#[cfg(unix)]
fn terminate(pid: u32) {
    let _ = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status();
}

/// The env files, then the `NAME=...` arguments, in override order. Read
/// before anything is minted so a typo costs no session.
fn read_assignments(args: &RunArgs) -> Result<Vec<Assignment>, CliError> {
    let mut all = Vec::new();
    for path in &args.env_files {
        let contents = std::fs::read_to_string(path).map_err(|e| CliError::Io {
            context: format!("reading the env file {}", path.display()),
            source: e,
        })?;
        all.extend(inject::parse_env_file(&contents, path)?);
    }
    for raw in &args.assignments {
        all.push(inject::parse_assignment(raw)?);
    }
    Ok(all)
}

async fn run(args: RunArgs, verbose: bool) -> Result<ExitCode, CliError> {
    let assignments = read_assignments(&args)?;
    let program = args.command[0].clone();
    let name = std::path::Path::new(&program)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| program.clone());
    let given = given_session(&args.mint, &args.given, session_token_from_env().ok())?;
    if given.is_none() {
        // Fail on a missing bundle before touching the network.
        bundle_or_session(&args.mint)?;
    }
    check_listen(args.listen)?;
    check_proxy(&args.port.proxy).await?;
    let client = launcher_client(&args.mint.broker, given.is_some(), &SessionStore::system())?;
    let dir = private_dir()?;
    let (trust, _) = prepare_trust(&client, &args.port, dir.path()).await?;
    let live = open_session(&client, &args.mint, given, &[("command", name.clone())]).await?;
    let session_port = match SessionPort::start(
        args.listen,
        &args.port.proxy,
        live.auth.clone(),
        live.listing(),
        port_password(&args.port),
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            live.end().await;
            return Err(e.into());
        }
    };
    let trust_env = agent_env(&session_port.url(), &trust);
    let reserved: Vec<String> = trust_env.iter().map(|(k, _)| k.clone()).collect();
    let requested = match inject::resolve(&assignments, &live.services, &reserved) {
        Ok(env) => env,
        Err(e) => {
            session_port.stop();
            live.end().await;
            return Err(e.into());
        }
    };
    // Placeholders a service exports by itself, then what was asked for,
    // then the proxy and trust variables, which nothing may override.
    let env: Vec<(String, String)> = placeholder_env(&live.services)
        .into_iter()
        .chain(requested)
        .chain(trust_env)
        .collect();
    detail(verbose, || {
        format!(
            "running '{name}' with bundle '{}' (session {}) through {} -> {}",
            bundle_name(&live),
            live.current.load().id,
            session_port.addr,
            args.port.proxy
        )
    });
    if !args.no_skill_hint && std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        if let Some(hint) = skill_hint(&name) {
            say(hint);
        }
    }
    let spawned = inject::agent_command(&program, &args.command[1..], &env).spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            session_port.stop();
            live.end().await;
            return Err(CliError::Io {
                context: format!("starting '{program}'"),
                source: e,
            });
        }
    };
    let status = loop {
        tokio::select! {
            status = child.wait() => break status,
            signal = stop_signal() => {
                let signal = signal?;
                // Ctrl-C already reached the child through the terminal's
                // process group; SIGTERM from a service manager did not.
                #[cfg(unix)]
                if signal == "SIGTERM" {
                    if let Some(pid) = child.id() {
                        terminate(pid);
                    }
                }
                info!(signal, "waiting for the command to exit");
            }
        }
    };
    session_port.stop();
    let ended = live.end().await;
    drop(dir);
    let status = status.map_err(|e| CliError::Io {
        context: format!("waiting for '{program}'"),
        source: e,
    })?;
    // Silent otherwise: the command's own output and exit code are the
    // result, and anything added here would end up in what reads them.
    detail(verbose, || {
        format!("'{name}' exited ({status}); ended {ended} session(s)")
    });
    Ok(exit_code(status))
}

fn skill_command(
    install: bool,
    project: bool,
    copy: bool,
    dir: Option<PathBuf>,
    force: bool,
) -> Result<ExitCode, CliError> {
    if !install {
        print!("{}", skill::SKILL_MD);
        return Ok(ExitCode::SUCCESS);
    }
    let placed = match dir {
        Some(dir) => {
            let (path, outcome) = skill::install(&dir, force)?;
            vec![skill::Placed {
                agents: "the agent reading it",
                path,
                outcome,
            }]
        }
        None => {
            let base = if project {
                std::env::current_dir().map_err(|e| CliError::Io {
                    context: "finding this project's folder".into(),
                    source: e,
                })?
            } else {
                skill::home()?
            };
            let claude_code = for_claude_code(home_dir().as_deref(), &base, project, copy);
            let (placed, failed) = skill::install_for_agents(&base, claude_code, copy, force);
            let again = force_command(project, copy);
            // What was placed before a failure is still reported.
            for p in &placed {
                say(skill_installed(p, &again));
            }
            for e in &failed {
                say(e);
            }
            return Ok(if failed.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
    };
    // `install` refuses another version rather than keeping it.
    for p in placed {
        say(skill_installed(
            &p,
            "tokenless skill --install --dir <skills dir> --force",
        ));
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether `skill --install` places the skill for Claude Code too: when it
/// is set up for this user or this project, or asked for with `--copy`,
/// which only Claude Code's folder takes. Also when no agent is set up yet,
/// as on a fresh machine where Claude Code has not run: only someone who
/// has set up Codex alone goes without the link.
fn for_claude_code(home: Option<&Path>, base: &Path, project: bool, copy: bool) -> bool {
    copy || home
        .is_none_or(|h| skill::Agent::ClaudeCode.set_up(h) || !skill::Agent::Codex.set_up(h))
        || (project && base.join(".claude").is_dir())
}

/// The `skill --install` that replaces a kept copy with this version in
/// the same place and the same way, a copy staying a copy.
fn force_command(project: bool, copy: bool) -> String {
    let project = if project { " --project" } else { "" };
    let copy = if copy { " --copy" } else { "" };
    format!("tokenless skill --install{project}{copy} --force")
}

/// What `skill --install` did for one agent; `force` is the command that
/// would replace a kept copy, for the same place.
fn skill_installed(p: &skill::Placed, force: &str) -> String {
    let what = match p.outcome {
        skill::Installed::Created => "installed",
        skill::Installed::Linked => "linked",
        skill::Installed::Unchanged => "already up to date",
        skill::Installed::Replaced => "replaced",
        skill::Installed::Kept => {
            return format!(
                "skill left as it is at {} ({}): it is another version, which works; {force} replaces it with this one",
                p.path.display(),
                p.agents
            )
        }
    };
    format!("skill {what} at {} ({})", p.path.display(), p.agents)
}

/// `--check` exits with this when a newer release exists.
const UPDATE_AVAILABLE: u8 = 10;

/// What `--check` says when `latest` is out: how to update, which in the
/// container `image` is pulling the new tag.
fn available(image: Option<&str>, current: &semver::Version, latest: &semver::Version) -> String {
    match image {
        Some(image) => format!(
            "{latest} is available (this is {current}); pull {image}:{latest} and recreate the container"
        ),
        None => format!("{latest} is available (this is {current}); update with: tokenless update"),
    }
}

async fn update_command(args: UpdateArgs) -> Result<ExitCode, CliError> {
    let image = std::env::var(update::CONTAINER_IMAGE_ENV).ok();
    if let (Some(image), false) = (&image, args.check) {
        return Err(UpdateError::Container {
            image: image.clone(),
        }
        .into());
    }
    let installed = std::env::current_exe()
        .and_then(|p| p.canonicalize())
        .map_err(|e| CliError::Io {
            context: "finding this binary".into(),
            source: e,
        })?;
    let current = update::parse_tag(update::VERSION)?;
    let options = update::Options {
        mirror: args.download_url,
        wanted: match args.release {
            Some(tag) => update::Wanted::Release(tag),
            None => update::Wanted::Latest,
        },
        check_only: args.check,
        cosign: update::find_on_path("cosign"),
        require_signature: args.require_signature,
        ca_file: args.download_ca,
        ..update::Options::new(args.repo)
    };
    // A stop signal (Ctrl-C, or systemd stopping the update's unit) ends the
    // update here, so what it staged next to the binary is removed.
    let interrupted = async {
        match stop_signal().await {
            Ok(signal) => signal,
            Err(_) => std::future::pending().await,
        }
    };
    // Biased, so the signal listeners are installed before the update's
    // first poll stages its file: a stop signal in between would otherwise
    // kill the process outright and leave that file behind.
    let outcome = tokio::select! {
        biased;
        signal = interrupted => {
            return Err(UpdateError::Interrupted {
                signal,
                binary: installed.display().to_string(),
            }
            .into())
        }
        outcome = update::update(&options, &installed, &current) => outcome?,
    };
    match outcome {
        UpdateOutcome::UpToDate { current, latest } if latest < current => {
            say(format_args!(
                "this is {current}, newer than the latest release {latest}"
            ));
            Ok(ExitCode::SUCCESS)
        }
        UpdateOutcome::UpToDate { current, .. } => {
            say(format_args!("{current} is the latest release"));
            Ok(ExitCode::SUCCESS)
        }
        UpdateOutcome::Available { current, latest } => {
            say(available(image.as_deref(), &current, &latest));
            Ok(ExitCode::from(UPDATE_AVAILABLE))
        }
        UpdateOutcome::Updated {
            path,
            from,
            to,
            signature_verified,
        } => {
            let checked = if signature_verified {
                "checksum and signature verified"
            } else {
                "checksum verified; install cosign to also verify the signature"
            };
            say(format_args!(
                "updated {} from {from} to {to} ({checked})",
                path.display()
            ));
            say("restart tokenless serve and tokenless node run to use it");
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let agent_side = matches!(
        cli.command,
        Command::Api { .. }
            | Command::Session { .. }
            | Command::Run(_)
            | Command::Mcp(_)
            | Command::Skill { .. }
            | Command::Admin { .. }
            | Command::Login { .. }
            | Command::Logout { .. }
            | Command::SignIns { .. }
            | Command::Alerts { .. }
            | Command::Tripwire { .. }
            | Command::Service { .. }
            | Command::Vault { .. }
            | Command::Bundle { .. }
            | Command::Status { .. }
            | Command::Proxy { .. }
            | Command::Update(_)
    );
    let (telemetry, settings, failed) = start_telemetry(&cli.command);
    init_logging(agent_side, &telemetry);
    report_telemetry(&telemetry, &settings, failed);
    let mut stopped = Stopped::Normally;
    let result = match cli.command {
        Command::Api { command } => console_api::run(command).await,
        Command::Serve(args) => serve(args).await.map(|()| ExitCode::SUCCESS),
        Command::Node { command } => node(command, &telemetry).await.map(|how| {
            stopped = how;
            ExitCode::SUCCESS
        }),
        Command::Admin { command } => admin(command).await.map(|()| ExitCode::SUCCESS),
        Command::Login {
            server,
            username,
            manage,
            sso,
            no_browser,
        } => login(server, username, manage, sso, no_browser).await,
        Command::Logout { server } => logout(server).await,
        Command::Tripwire { command } => match command {
            TripwireCommand::Add {
                kind,
                name,
                vault,
                server,
            } => tripwires::add(kind, name, vault, server).await,
            TripwireCommand::List {
                vault,
                json,
                server,
            } => tripwires::list(vault, json, server).await,
            TripwireCommand::Remove {
                tripwire,
                vault,
                server,
            } => tripwires::remove(tripwire, vault, server).await,
        },
        Command::Alerts { command } => match command {
            AlertCommand::List { all, json, server } => alerts::list(all, json, server).await,
            AlertCommand::Ack { alert, server } => alerts::acknowledge(alert, server).await,
        },
        Command::SignIns { command } => match command {
            SignInCommand::List { user, json, server } => sign_ins::list(user, json, server).await,
            SignInCommand::Revoke {
                sign_in,
                others,
                user,
                server,
            } => {
                let what = match (sign_in, others, user) {
                    (Some(id), _, _) => Ok(sign_ins::Revoke::One(id)),
                    (None, true, _) => Ok(sign_ins::Revoke::Others),
                    (None, false, Some(user)) => Ok(sign_ins::Revoke::User(user)),
                    (None, false, None) => Err(LauncherError::config(
                        "say which sign-in to end: an id, --others or --user <username>",
                    )),
                };
                match what {
                    Ok(what) => sign_ins::revoke(what, server).await,
                    Err(e) => Err(e.into()),
                }
            }
        },
        Command::Service { command } => service(command).await,
        Command::Vault {
            command: VaultCommand::List { json, server },
        } => list::vaults(json, server).await,
        Command::Vault {
            command: VaultCommand::Join { vault, server },
        } => members::join(vault, server).await,
        Command::Vault {
            command: VaultCommand::Member { command },
        } => match command {
            MemberCommand::List {
                vault,
                json,
                server,
            } => members::list(vault, json, server).await,
            MemberCommand::Set {
                vault,
                username,
                role,
                server,
            } => members::set(vault, username, role, server).await,
            MemberCommand::Remove {
                vault,
                username,
                server,
            } => members::remove(vault, username, server).await,
        },
        Command::Bundle {
            command:
                BundleCommand::List {
                    vault,
                    json,
                    server,
                },
        } => list::bundles(vault, json, server).await,
        Command::Bundle {
            command: BundleCommand::Key { command },
        } => bundle_key(command).await,
        Command::Status { json, server } => setup::status_command(server, json).await,
        Command::Proxy { command } => proxy(command).await,
        Command::Session { command } => session(command, cli.verbose).await,
        Command::Run(args) => run(args, cli.verbose).await,
        Command::Mcp(args) => mcp_command(args).await,
        Command::Skill {
            install,
            project,
            copy,
            dir,
            force,
        } => skill_command(install, project, copy, dir, force),
        Command::Update(args) => update_command(args).await,
    };
    let code = match result {
        Ok(code) => code,
        Err(e) => {
            if agent_side {
                eprintln!("tokenless: {e}");
            } else {
                error!(error = %e, "tokenless exited with an error");
            }
            ExitCode::FAILURE
        }
    };
    match stopped {
        Stopped::AtOnce => telemetry.abandon(),
        // Sending what is queued can take the exporters' timeouts; a stop
        // signal meanwhile ends the wait.
        Stopped::Normally => tokio::select! {
            () = telemetry.shutdown() => {}
            () = async {
                if stop_signal().await.is_err() {
                    std::future::pending::<()>().await;
                }
            } => warn!("stop signal: exiting without sending the OpenTelemetry data still queued"),
        },
    }
    code
}

#[cfg(test)]
mod tests {
    #[test]
    fn session_info_shows_the_rule_a_request_can_name() {
        use tokenless_control::service::sessions::DiscoveredService;
        use tokenless_core::ids::RuleId;
        let service = |credential: &str| DiscoveredService {
            grant_expires_at: None,
            rule_id: RuleId::new(),
            rule: format!("{credential} rule"),
            credential: credential.into(),
            template_id: "github".into(),
            service: "GitHub".into(),
            hosts: vec!["api.github.com".into()],
            paths: vec!["/*".into()],
            methods: vec!["*".into()],
            enabled: true,
            placeholders: vec![],
            kind: Default::default(),
            mcp_path: None,
        };
        let (work, personal) = (service("Work GitHub"), service("Personal GitHub"));
        let shown = super::describe_services(&super::PortServices {
            bundle: Some("two-accounts".into()),
            services: vec![work.clone(), personal.clone()],
        });
        for s in [&work, &personal] {
            let line = format!("  rule:    {} ({})", s.rule_id, s.rule);
            assert!(shown.contains(&line), "{shown}");
        }
    }

    #[test]
    fn login_accepts_sso_and_rejects_password_or_browser_flag_conflicts() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from([
            "tokenless",
            "login",
            "--sso",
            "keycloak",
            "--manage",
            "--no-browser"
        ])
        .is_ok());
        assert!(super::Cli::try_parse_from([
            "tokenless",
            "login",
            "--sso",
            "keycloak",
            "--username",
            "alice"
        ])
        .is_err());
        assert!(super::Cli::try_parse_from(["tokenless", "login", "--no-browser"]).is_err());
    }

    #[test]
    fn the_root_key_comes_from_one_place_and_rotation_names_its_target() {
        use clap::Parser;
        let kms = "ovh-okms://eu-west-rbx.okms.ovh.net/0f6e3f86-1c3c-4a4e-9a51-2f4f0d8a0c11/5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b";
        let parse =
            |args: &[&str]| super::Cli::try_parse_from(["tokenless"].iter().chain(args).copied());
        assert!(parse(&["serve", "--root-key-kms", kms, "--kms-token-file", "t"]).is_ok());
        assert!(parse(&[
            "serve",
            "--root-key-kms",
            kms,
            "--kms-client-cert",
            "c",
            "--kms-client-key",
            "k"
        ])
        .is_ok());
        // A move between clouds may need one credential for each.
        let Ok(cli) = parse(&[
            "admin",
            "rotate-root-key",
            "--root-key-kms",
            kms,
            "--kms-token-file",
            "t",
            "--to-kms",
            "gcp-kms://projects/p/locations/l/keyRings/r/cryptoKeys/k",
            "--kms-credentials-file",
            "sa.json",
        ]) else {
            panic!("a move from one KMS to another parses")
        };
        let super::Command::Admin {
            command: super::AdminCommand::RotateRootKey { key, .. },
        } = cli.command
        else {
            panic!("expected rotate-root-key")
        };
        let both = key.kms.config(kms);
        assert_eq!(
            (both.token_file, both.credentials_file),
            (Some("t".into()), Some("sa.json".into()))
        );
        // One root key, and one credential for it.
        assert!(parse(&["serve", "--root-key-kms", kms, "--root-key-file", "f"]).is_err());
        assert!(parse(&[
            "serve",
            "--root-key-kms",
            kms,
            "--kms-token-file",
            "t",
            "--kms-client-cert",
            "c"
        ])
        .is_err());

        // Rotation needs exactly one target.
        assert!(parse(&["admin", "rotate-root-key"]).is_err());
        assert!(parse(&["admin", "rotate-root-key", "--out", "n", "--to-kms", kms]).is_err());
        let Ok(cli) = parse(&[
            "admin",
            "rotate-root-key",
            "--root-key-file",
            "old",
            "--to-kms",
            kms,
            "--kms-token-file",
            "t",
        ]) else {
            panic!("a rotation to a KMS key parses")
        };
        let super::Command::Admin {
            command: super::AdminCommand::RotateRootKey { to_kms, key, .. },
        } = cli.command
        else {
            panic!("expected rotate-root-key")
        };
        assert_eq!(to_kms.as_deref(), Some(kms));
        let target = key.kms.config(kms);
        assert_eq!(
            target.token_file.as_deref(),
            Some(std::path::Path::new("t"))
        );
        assert!(matches!(
            key.input(),
            Ok(Some(super::RootKeyInput::File(_)))
        ));
    }

    #[test]
    fn a_fresh_machine_gets_the_skill_for_claude_code_too() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let (h, p) = (Some(home.path()), project.path());
        // No agent set up yet: Claude Code may simply not have run.
        assert!(super::for_claude_code(h, p, false, false));
        assert!(super::for_claude_code(h, p, true, false));
        assert!(super::for_claude_code(None, p, true, false));
    }

    #[test]
    fn copy_places_the_skill_for_claude_code_before_it_is_set_up() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let (h, p) = (Some(home.path()), project.path());
        // Only Codex is set up, so Claude Code needs `--copy` or its folder.
        std::fs::create_dir_all(home.path().join(".codex")).unwrap();
        assert!(!super::for_claude_code(h, p, false, false));
        assert!(!super::for_claude_code(h, p, true, false));
        assert!(super::for_claude_code(h, p, false, true));
        assert!(super::for_claude_code(h, p, true, true));
        std::fs::create_dir_all(p.join(".claude")).unwrap();
        assert!(super::for_claude_code(h, p, true, false));
        assert!(!super::for_claude_code(h, p, false, false));
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        assert!(super::for_claude_code(h, p, false, false));
    }

    #[test]
    fn a_kept_skill_names_the_force_command_for_the_same_place() {
        let kept = super::skill::Placed {
            agents: "Claude Code",
            path: std::path::PathBuf::from("repo/.claude/skills/tokenless/SKILL.md"),
            outcome: super::skill::Installed::Kept,
        };
        let line = super::skill_installed(&kept, &super::force_command(true, false));
        assert!(
            line.contains("; tokenless skill --install --project --force replaces it"),
            "{line}"
        );
        // A copy is replaced by a copy, never swapped for a link.
        assert_eq!(
            super::force_command(false, true),
            "tokenless skill --install --copy --force"
        );
        assert_eq!(
            super::force_command(true, true),
            "tokenless skill --install --project --copy --force"
        );
        assert_eq!(
            super::force_command(false, false),
            "tokenless skill --install --force"
        );
    }

    use super::*;

    #[test]
    fn the_run_hint_names_the_proxy_only_off_its_default() {
        assert_eq!(
            run_hint("127.0.0.1:3128".parse().unwrap()),
            "tokenless run -- <agent>"
        );
        assert_eq!(
            run_hint("127.0.0.1:4128".parse().unwrap()),
            "tokenless run --proxy 127.0.0.1:4128 -- <agent>"
        );
    }

    #[test]
    fn a_check_in_the_container_says_to_pull_the_image() {
        let (current, latest) = (semver::Version::new(0, 2, 0), semver::Version::new(0, 3, 0));
        assert_eq!(
            available(None, &current, &latest),
            "0.3.0 is available (this is 0.2.0); update with: tokenless update"
        );
        assert_eq!(
            available(Some("ghcr.io/o/tokenless"), &current, &latest),
            "0.3.0 is available (this is 0.2.0); pull ghcr.io/o/tokenless:0.3.0 and recreate the container"
        );
    }

    #[test]
    fn the_version_is_the_build_s_own() {
        let cli = Cli::try_parse_from(["tokenless", "--version"]);
        let Err(e) = cli else {
            panic!("--version prints and exits");
        };
        assert_eq!(
            e.to_string().trim(),
            format!("tokenless {}", update::VERSION)
        );
    }

    /// The `tokenless ...` commands in `md`, each with whether it is a whole
    /// command line (in a shell block, `\` continuations joined) or inline
    /// code, which may only name one (`tokenless run`). Words before a pipe
    /// and `NAME=value` in front are dropped; spans with `<...>` or `...` in
    /// them are patterns and are left out.
    fn suggested_commands(md: &str) -> Vec<(String, bool)> {
        let mut found = Vec::new();
        let mut keep = |span: &str, whole: bool| {
            let span = span.split(" #").next().unwrap_or(span);
            let span = span.rsplit('|').next().unwrap_or(span).trim();
            let words: Vec<&str> = span
                .split_whitespace()
                .skip_while(|w| w.contains('=') && !w.starts_with('-'))
                .collect();
            if words.first() == Some(&"tokenless") && !span.contains('<') && !span.contains("...") {
                found.push((words.join(" "), whole));
            }
        };
        let mut fenced = false;
        let mut command = String::new();
        for line in md.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                command.push_str(trimmed.trim_end_matches('\\'));
                command.push(' ');
                if !trimmed.ends_with('\\') {
                    keep(&command, true);
                    command.clear();
                }
            } else {
                for span in line.split('`').skip(1).step_by(2) {
                    keep(span, false);
                }
            }
        }
        found
    }

    #[test]
    fn every_command_the_skill_suggests_exists() {
        // An agent runs, or hands the user, what the skill says word for
        // word, so a renamed command or flag must fail here first.
        let commands = suggested_commands(skill::SKILL_MD);
        for wanted in [
            "tokenless serve --data-dir ~/.tokenless",
            "tokenless status --json",
            "tokenless service templates OPENAI_API_KEY --json",
            "tokenless service add openai --vault personal --bundle my-agent --secret-file --open",
            "tokenless service add openai --vault personal --bundle my-agent --web --open",
            "tokenless proxy add --name laptop --state ~/.tokenless/node.json",
            "tokenless node run --state ~/.tokenless/node.json",
            "tokenless run --vault personal --bundle my-agent -- claude",
        ] {
            assert!(
                commands.iter().any(|(c, _)| c == wanted),
                "{wanted}: {commands:#?}"
            );
        }
        for (command, whole) in &commands {
            let Err(e) = Cli::try_parse_from(command.split_whitespace()) else {
                continue;
            };
            // Naming a command leaves out what it needs; it still has to
            // name commands and flags that exist.
            let unknown = matches!(
                e.kind(),
                clap::error::ErrorKind::UnknownArgument | clap::error::ErrorKind::InvalidSubcommand
            );
            if *whole || unknown {
                panic!("the skill suggests `{command}`, which does not parse:\n{e}");
            }
        }
    }

    #[test]
    fn onboarding_login_examples_select_the_same_remote_broker_for_both_login_methods() {
        let (_, onboarding) = skill::SKILL_MD
            .split_once("## Add a service for the user")
            .unwrap();
        let (onboarding, _) = onboarding.split_once("\n## ").unwrap();
        let broker = "https://broker.example.com";
        let examples = onboarding
            .replace("<broker-url>", broker)
            .replace("<provider-slug>", "team-sso");
        let mut methods = Vec::new();
        for (command, _) in suggested_commands(&examples) {
            if command.starts_with("tokenless login ") {
                let cli = Cli::try_parse_from(command.split_whitespace()).unwrap();
                let Command::Login {
                    server,
                    sso,
                    manage,
                    ..
                } = cli.command
                else {
                    panic!("expected a login command");
                };
                assert!(manage);
                assert_eq!(server, broker);
                methods.push(sso);
            }
        }
        methods.sort();
        assert_eq!(methods, [None, Some("team-sso".into())]);
    }

    #[test]
    fn the_skill_keeps_keys_and_identities_out_of_the_project() {
        // The skill's setup runs in the user's project, where `./data` and
        // `./node.json` (the root key, the proxy's private keys) would sit
        // one `git add .` away from a commit. Every command that writes one
        // names a path in the home directory.
        let outside = |path: &std::path::Path| path.starts_with("~/") || path.is_absolute();
        for (command, whole) in suggested_commands(skill::SKILL_MD) {
            let Ok(cli) = Cli::try_parse_from(command.split_whitespace()) else {
                continue;
            };
            let written = match &cli.command {
                Command::Serve(args) => &args.data_dir,
                Command::Proxy {
                    command: ProxyCommand::Add { state, .. },
                }
                | Command::Node {
                    command: NodeCommand::Join { state, .. } | NodeCommand::Run { state, .. },
                } => state,
                _ => continue,
            };
            assert!(whole, "`{command}` is only named, never shown in full");
            assert!(
                outside(written),
                "the skill suggests `{command}`, which writes {} in the project",
                written.display()
            );
        }
    }

    #[test]
    fn update_check_does_not_take_a_release() {
        // A check says whether a newer release exists; a named one is no answer.
        assert!(Cli::try_parse_from(["tokenless", "update", "--check"]).is_ok());
        assert!(Cli::try_parse_from(["tokenless", "update", "--release", "v0.1.0"]).is_ok());
        assert!(
            Cli::try_parse_from(["tokenless", "update", "--check", "--release", "v0.1.0"]).is_err()
        );
    }

    #[test]
    fn a_wildcard_listener_is_signed_in_to_on_loopback() {
        let at = |s: &str| sign_in_addr(s.parse().unwrap()).to_string();
        assert_eq!(at("0.0.0.0:8080"), "127.0.0.1:8080");
        assert_eq!(at("[::]:8080"), "[::1]:8080");
        assert_eq!(at("192.0.2.10:8080"), "192.0.2.10:8080");
    }

    fn run_args(args: &[&str]) -> RunArgs {
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            run: RunArgs,
        }
        let argv = ["tokenless"].iter().chain(args).chain(&["--", "claude"]);
        Wrapper::try_parse_from(argv).unwrap().run
    }

    #[test]
    fn run_can_be_told_not_to_mention_the_skill() {
        assert!(run_args(&["--no-skill-hint"]).no_skill_hint);
        assert!(!run_args(&[]).no_skill_hint);
    }

    fn token(value: &str) -> Option<Zeroizing<String>> {
        Some(Zeroizing::new(value.to_string()))
    }

    /// A session store that counts how often it is read.
    #[derive(Default)]
    struct CountingVault(std::sync::atomic::AtomicUsize);

    impl SessionVault for CountingVault {
        fn load(&self, _server: &str) -> Result<Option<account::SavedSession>, LauncherError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        }
        fn save(&self, _session: &account::SavedSession) -> Result<(), LauncherError> {
            Ok(())
        }
        fn delete(&self, _server: &str) -> Result<bool, LauncherError> {
            Ok(false)
        }
    }

    #[test]
    fn a_given_session_token_never_opens_the_saved_sign_in() {
        let args = run_args(&["--server", "http://127.0.0.1:9"]);
        let vault = CountingVault::default();
        launcher_client(&args.mint.broker, true, &vault).unwrap();
        assert_eq!(vault.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Minting from a bundle signs in, so it reads the saved session
        // (unless an API key is set, which comes first).
        if std::env::var_os("TOKENLESS_API_KEY").is_none() {
            launcher_client(&args.mint.broker, false, &vault).unwrap();
            assert_eq!(vault.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    /// Remembers which saved sign-ins were read.
    #[derive(Default)]
    struct RecordingVault(std::sync::Mutex<Vec<String>>);

    impl SessionVault for RecordingVault {
        fn load(&self, key: &str) -> Result<Option<account::SavedSession>, LauncherError> {
            self.0.lock().unwrap().push(key.to_owned());
            Ok(Some(account::SavedSession {
                server: "http://127.0.0.1:9".into(),
                username: "someone".into(),
                totp_enrolled: false,
                token: "t".into(),
                csrf_token: "c".into(),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
                manage: key.ends_with("#manage"),
            }))
        }
        fn save(&self, _session: &account::SavedSession) -> Result<(), LauncherError> {
            Ok(())
        }
        fn delete(&self, _server: &str) -> Result<bool, LauncherError> {
            Ok(false)
        }
    }

    #[test]
    fn run_never_reads_the_manage_sign_in_and_management_prefers_it() {
        if std::env::var_os("TOKENLESS_API_KEY").is_some() {
            return;
        }
        let args = run_args(&["--server", "http://127.0.0.1:9/"]);
        let vault = RecordingVault::default();
        launcher_client(&args.mint.broker, false, &vault).unwrap();
        assert_eq!(*vault.0.lock().unwrap(), ["http://127.0.0.1:9"]);

        let vault = RecordingVault::default();
        signed_in_client(&args.mint.broker, &vault, true).unwrap();
        assert_eq!(*vault.0.lock().unwrap(), ["http://127.0.0.1:9#manage"]);
    }

    #[test]
    fn a_session_ends_itself_from_a_token_file_or_by_id_never_both() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["tokenless", "session", "revoke"].iter().chain(args)).map(|_| ())
        };
        assert!(parse(&["--session-token-file", "token.txt"]).is_ok());
        assert!(parse(&["--id", "4729a575-c2bb-4348-a77b-14aae3808e16"]).is_ok());
        assert!(parse(&["--session-token-file", "token.txt", "--id", "x"]).is_err());
    }

    #[test]
    fn run_uses_a_given_session_or_mints_from_a_bundle_never_both() {
        let given = |args: &[&str], env: Option<Zeroizing<String>>| {
            let a = run_args(args);
            given_session(&a.mint, &a.given, env).map(|t| t.map(|t| t.to_string()))
        };
        // A token in the environment and no bundle: use it as is.
        assert_eq!(
            given(&[], token(" v4.public.abc\n")).unwrap().as_deref(),
            Some("v4.public.abc")
        );
        // A bundle and no token: mint.
        assert_eq!(given(&["--bundle", "code-review"], None).unwrap(), None);
        // Both: refuse rather than guess.
        let err = given(&["--bundle", "code-review"], token("v4.public.abc"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("unset one"), "{err}");
        // Flags that shape a new session are refused with a given one,
        // rather than ignored.
        let err = given(
            &["--request-limit", "10", "--ttl", "1h"],
            token("v4.public.abc"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.starts_with("--ttl, --request-limit only apply"),
            "{err}"
        );
        assert!(given(&["--name", "x"], token("v4.public.abc")).is_err());
        assert!(given(&["--label", "a=b"], token("v4.public.abc")).is_err());
        // Neither: minting then asks for a bundle.
        let none = run_args(&[]);
        assert_eq!(given(&[], None).unwrap(), None);
        let err = bundle_or_session(&none.mint).unwrap_err().to_string();
        assert!(err.contains("TOKENLESS_SESSION_TOKEN"), "{err}");
        // `session create` only mints, so it doesn't suggest a session token
        // it would never read.
        let err = mint_request(&none.mint, &[]).unwrap_err().to_string();
        assert!(err.contains("--bundle"), "{err}");
        assert!(!err.contains("TOKENLESS_SESSION_TOKEN"), "{err}");
        // A token file wins over the environment, and conflicts with --bundle.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        std::fs::write(&file, "v4.public.file\n").unwrap();
        let path = file.to_str().unwrap();
        assert_eq!(
            given(&["--session-token-file", path], token("v4.public.env"))
                .unwrap()
                .as_deref(),
            Some("v4.public.file")
        );
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            run: RunArgs,
        }
        assert!(Wrapper::try_parse_from([
            "tokenless",
            "--session-token-file",
            path,
            "--bundle",
            "x",
            "--",
            "claude"
        ])
        .is_err());
    }

    #[test]
    fn token_file_accepts_the_protocol_limit_and_bounds_the_read() {
        use tokenless_core::session::MAX_TOKEN_LEN;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("session");
        let at_limit = "x".repeat(MAX_TOKEN_LEN);
        std::fs::write(&path, format!("{at_limit}\r\n")).unwrap();
        assert_eq!(read_token_file(&path).unwrap().len(), MAX_TOKEN_LEN);
        std::fs::write(&path, format!("{at_limit}x")).unwrap();
        assert!(read_token_file(&path)
            .unwrap_err()
            .to_string()
            .contains("exceeds"));
        std::fs::write(&path, " ".repeat(MAX_TOKEN_LEN * 4)).unwrap();
        assert!(read_token_file(&path)
            .unwrap_err()
            .to_string()
            .contains("file exceeds"));
    }

    #[test]
    fn a_session_name_is_its_name_label() {
        let a = run_args(&["--bundle", "code-review", "--name", " laptop "]);
        let request = mint_request(&a.mint, &[("command", "claude".into())]).unwrap();
        assert_eq!(
            request.labels.get("name").map(String::as_str),
            Some("laptop")
        );
        assert_eq!(
            request.labels.get("command").map(String::as_str),
            Some("claude")
        );
    }
}
