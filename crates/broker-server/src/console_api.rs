// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use broker_server::launcher::account::{
    management_base, session_or_public_request, validate_session_route, ConsoleClient, SessionStore,
};
use broker_server::launcher::LauncherError;
use bytes::Bytes;
use clap::Subcommand;
use reqwest::Method;

use crate::{CliError, TerminalPrompter};

#[derive(Subcommand)]
pub enum Command {
    /// List HTTP methods and paths supported by this CLI version.
    Routes,
    /// Call a path relative to /api/v1. Writes the response body to stdout.
    Request {
        #[arg(value_parser = ["GET", "POST", "PUT", "PATCH", "DELETE"])]
        method: String,
        /// Example: /vaults or '/audit?page=2'.
        path: String,
        /// JSON request body file. Use - for stdin.
        #[arg(long, value_name = "FILE")]
        input: Option<PathBuf>,
        /// Call without a session, for public workflows such as invite acceptance.
        #[arg(long)]
        anonymous: bool,
        /// Use a proxy session bearer for /sessions/self or /sessions/revoke-self.
        #[arg(long, value_name = "FILE", conflicts_with = "anonymous")]
        session_token_file: Option<PathBuf>,
        #[arg(long, env = "TOKENLESS_URL", default_value = "http://127.0.0.1:8080")]
        server: String,
    },
}

fn input_json(path: PathBuf) -> Result<Bytes, CliError> {
    let input: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(&path).map_err(|source| CliError::Io {
            context: format!("opening JSON input {}", path.display()),
            source,
        })?)
    };
    // Axum's JSON extractor accepts at most 2 MiB.
    const MAX_JSON: u64 = 2 * 1024 * 1024;
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    input
        .take(MAX_JSON + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| CliError::Io {
            context: "reading management API JSON input".into(),
            source,
        })?;
    if bytes.len() as u64 > MAX_JSON {
        return Err(LauncherError::config("management API JSON input exceeds 2 MiB").into());
    }
    std::str::from_utf8(&bytes).map_err(|error| {
        LauncherError::config(format!(
            "JSON input must be UTF-8 (invalid byte at offset {})",
            error.valid_up_to()
        ))
    })?;
    // Validate the wire document without allocating owned strings for its secrets.
    serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).map_err(|e| {
        LauncherError::config(format!(
            "could not read JSON input at line {}, column {}",
            e.line(),
            e.column()
        ))
    })?;
    Ok(Bytes::from_owner(bytes))
}

fn decode_id<T: std::str::FromStr>(segment: &str) -> Option<T> {
    percent_encoding::percent_decode_str(segment)
        .decode_utf8()
        .ok()?
        .parse()
        .ok()
}

fn sign_in_guidance(method: &str, route: &str) -> Option<&'static str> {
    let mut parts = route.strip_prefix('/')?.split('/');
    if method.eq_ignore_ascii_case("get")
        && parts.next() == Some("auth")
        && parts.next() == Some("oidc")
    {
        match (parts.next(), parts.next(), parts.next()) {
            (Some("callback"), None, None) | (Some(_), Some("start"), None) => {
                return Some("use tokenless login --sso <provider-slug> for browser sign-in")
            }
            _ => {}
        }
    }
    (method.eq_ignore_ascii_case("post") && route == "/auth/login")
        .then_some("use tokenless login or tokenless login --manage")
}

enum CleanupReply {
    Empty,
    Revoked,
    User,
    Disabled(tokenless_core::ids::UserId),
}

impl CleanupReply {
    // These mutation receipts are a count or one user summary. A gateway
    // can return 200 with an unrelated body without reaching the broker.
    async fn receive(
        self,
        mut reply: reqwest::Response,
    ) -> Result<(Vec<u8>, Option<String>), LauncherError> {
        let invalid = || {
            LauncherError::config("unexpected broker mutation response; saved sign-ins were preserved, verify the operation before retrying")
        };
        if matches!(self, Self::Empty) {
            return if reply.status() == reqwest::StatusCode::NO_CONTENT {
                Ok((Vec::new(), None))
            } else {
                Err(invalid())
            };
        }
        if reply.status() != reqwest::StatusCode::OK {
            return Err(invalid());
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(|_| invalid())? {
            if body.len() + chunk.len() > 64 * 1024 {
                return Err(invalid());
            }
            body.extend_from_slice(&chunk);
        }
        let mut username = None;
        match self {
            Self::Revoked => {
                serde_json::from_slice::<tokenless_control::service::auth::SignInsRevoked>(&body)
                    .map_err(|_| invalid())?;
            }
            Self::User | Self::Disabled(_) => {
                let user: tokenless_control::service::auth::UserSummary =
                    serde_json::from_slice(&body).map_err(|_| invalid())?;
                if let Self::Disabled(id) = self {
                    if user.id != id || user.disabled_at.is_none() {
                        return Err(invalid());
                    }
                    username = Some(user.username);
                }
            }
            Self::Empty => unreachable!(),
        }
        Ok((body, username))
    }
}

pub async fn run(command: Command) -> Result<ExitCode, CliError> {
    let io = |source| CliError::Io {
        context: "writing management API output".into(),
        source,
    };
    let Command::Request {
        method,
        path,
        input,
        anonymous,
        session_token_file,
        server,
    } = command
    else {
        let mut out = std::io::stdout().lock();
        for (path, methods) in broker_server::api::MANAGEMENT_ROUTES {
            for method in *methods {
                if let Some(hint) = sign_in_guidance(method, path) {
                    writeln!(out, "{} {path} ({hint})", method.to_ascii_uppercase()).map_err(io)?;
                } else {
                    writeln!(out, "{} {path}", method.to_ascii_uppercase()).map_err(io)?;
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    };

    let method = Method::from_bytes(method.as_bytes())
        .map_err(|_| LauncherError::config("invalid HTTP method"))?;
    let route = path.split('?').next().unwrap_or_default();
    if let Some(hint) = sign_in_guidance(method.as_str(), route) {
        return Err(LauncherError::config(hint).into());
    }
    let server = management_base(&server)?;
    if session_token_file.is_some() {
        validate_session_route(&method, &path)?;
    }
    let body = input.map(input_json).transpose()?;
    let has_input = body.is_some();
    if anonymous || session_token_file.is_some() {
        let token = session_token_file
            .as_deref()
            .map(crate::read_token_file)
            .transpose()?;
        let response = session_or_public_request(
            &server,
            method,
            &path,
            body,
            token.as_ref().map(|s| s.as_str()),
        )
        .await;
        write_response(response, has_input).await
    } else {
        let store = SessionStore::system();
        let client = ConsoleClient::open(&store, &server, &TerminalPrompter)?;
        // Identify the requesting session before revoking it. A successful
        // revoke on an older broker carries no session metadata.
        let parts: Vec<_> = route.trim_start_matches('/').split('/').collect();
        // Cleanup lookups are best effort. Their failure must never prevent
        // the requested broker operation from being sent.
        let disables_user = matches!((method.as_str(), parts.as_slice()), ("PATCH", ["users", _]))
            && body
                .as_deref()
                .and_then(|json| {
                    serde_json::from_slice::<tokenless_control::service::users::UpdateUser>(json)
                        .ok()
                })
                .is_some_and(|update| update.disabled == Some(true));
        let receipt = match (method.as_str(), parts.as_slice()) {
            ("POST", ["auth", "password" | "logout"] | ["auth", "sign-ins", _, "revoke"]) => {
                Some(CleanupReply::Empty)
            }
            (
                "POST",
                ["auth", "sign-ins", "revoke-others"] | ["users", _, "sign-ins", "revoke"],
            ) => Some(CleanupReply::Revoked),
            ("POST", ["auth", "authenticator"] | ["auth", "authenticator", "remove"]) => {
                Some(CleanupReply::User)
            }
            ("PATCH", ["users", raw]) if disables_user => {
                decode_id(raw).map(CleanupReply::Disabled)
            }
            _ => None,
        };
        let mut other_target = None;
        let mut affected_username = None;
        let mut revokes_current = Ok(false);
        let other_revoked: Result<_, LauncherError> = async {
            match (method.as_str(), parts.as_slice()) {
                ("POST", ["auth", "sign-ins", raw, "revoke"]) => {
                    let Some(id) = decode_id(raw) else {
                        return Ok(None);
                    };
                    revokes_current = client.is_current_sign_in(id).await;
                    if matches!(revokes_current, Ok(true)) {
                        return Ok(None);
                    }
                    if let Some(other) = client.other_saved_client(&store)? {
                        if other.session().username == client.session().username
                            && other.is_current_sign_in(id).await?
                        {
                            return Ok(Some(other.session().clone()));
                        }
                    }
                }
                ("POST", ["users", raw, "sign-ins", "revoke"]) => {
                    let Some(id) = decode_id(raw) else {
                        return Ok(None);
                    };
                    revokes_current = client.me().await.map(|user| user.id == id);
                    if matches!(revokes_current, Ok(true)) {
                        affected_username = Some(client.session().username.clone());
                        return Ok(client
                            .other_saved_client(&store)?
                            .filter(|other| other.session().username == client.session().username)
                            .map(|other| other.session().clone()));
                    }
                    other_target = Some(id);
                }
                (
                    "POST",
                    ["auth", "password" | "authenticator"]
                    | ["auth", "authenticator", "remove"]
                    | ["auth", "sign-ins", "revoke-others"],
                ) => {
                    affected_username = Some(client.session().username.clone());
                    if let Some(other) = client.other_saved_client(&store)? {
                        if other.session().username == client.session().username {
                            return Ok(Some(other.session().clone()));
                        }
                    }
                }
                _ => (),
            }
            Ok(None)
        }
        .await;
        let response = client
            .request(method, &path, body, "calling the management API")
            .await;
        if let Ok(reply) = response {
            // The broker clears this cookie on logout. Forget only the sign-in it ended.
            let clears_session = reply
                .headers()
                .get_all(reqwest::header::SET_COOKIE)
                .iter()
                .any(|header| {
                    header
                        .to_str()
                        .ok()
                        .and_then(|cookie| cookie.split(';').next())
                        .and_then(|pair| pair.split_once('='))
                        == Some((tokenless_auth::cookie::SESSION_COOKIE, ""))
                });
            // Deliver the committed result before any local or network cleanup.
            let Some(receipt) = receipt else {
                return write_response(Ok(reply), has_input).await;
            };
            let (body, disabled_username) = receipt.receive(reply).await?;
            let written = {
                let mut out = std::io::stdout().lock();
                out.write_all(&body)
                    .and_then(|()| out.flush())
                    .map(|()| ExitCode::SUCCESS)
                    .map_err(io)
            };
            if let Some(username) = disabled_username {
                affected_username = Some(username);
            }
            let forget = |session| {
                if let Err(error) = store.forget(session) {
                    eprintln!(
                        "The broker revoked the sign-in. Local session cleanup failed: {error}"
                    );
                }
            };
            if clears_session || matches!(revokes_current, Ok(true)) {
                forget(client.session());
            } else if let Err(error) = revokes_current {
                eprintln!("Broker operation succeeded. Could not verify the current saved sign-in for cleanup: {error}");
            }
            match &other_revoked {
                Ok(Some(session)) => forget(session),
                Ok(None) => {}
                Err(error) => eprintln!("Revocation succeeded. Could not verify the other saved sign-in for cleanup: {error}"),
            }
            if affected_username.is_some() || other_target.is_some() {
                let saved = client.saved_for_cleanup(&store);
                if let Some(id) = other_target {
                    if saved
                        .iter()
                        .any(|s| s.username != client.session().username)
                    {
                        match client.username_by_id(id).await {
                            Ok(username) => affected_username = Some(username),
                            Err(error) => eprintln!("Broker operation succeeded. Could not verify the affected account for cleanup: {error}"),
                        }
                    }
                }
                if let Some(username) = affected_username {
                    client
                        .reconcile_saved_sessions(&store, saved, &username)
                        .await;
                }
            }
            return written;
        }
        write_response(response, has_input).await
    }
}

async fn write_response(
    response: Result<reqwest::Response, LauncherError>,
    has_input: bool,
) -> Result<ExitCode, CliError> {
    let io = |source| CliError::Io {
        context: "writing management API output".into(),
        source,
    };
    let mut response = response.map_err(|error| match error {
        // Older brokers include rejected JSON values in validation errors.
        LauncherError::Api {
            operation,
            status: 400,
            ref detail,
            ..
        } if has_input && detail.starts_with("bad request: invalid JSON body:") => {
            LauncherError::Api {
                operation,
                status: 400,
                title: "Bad Request".into(),
                detail: "check the JSON fields, types and values for this operation".into(),
            }
        }
        error => error,
    })?;
    let mut out = std::io::stdout().lock();
    while let Some(chunk) = response.chunk().await.map_err(|e| {
        LauncherError::config(format!("reading broker response: {}", e.without_url()))
    })? {
        out.write_all(&chunk).map_err(io)?;
    }
    out.flush().map_err(io)?;
    Ok(ExitCode::SUCCESS)
}
