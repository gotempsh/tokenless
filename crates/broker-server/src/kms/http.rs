// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The HTTP side every KMS shares: one client per KMS key, bounded waits
//! and answers, retries for what may pass on a second try, and errors that
//! name the key and never a credential.
//!
//! These requests carry the instance key, so the KMS's certificate is
//! checked against the bundled public roots only, whatever the host trusts.

use std::time::Duration;

use reqwest::{Client, RequestBuilder, StatusCode};
use tokenless_control::ControlError;
use tracing::warn;
use zeroize::Zeroizing;

use crate::webhook_transport::describe;
use crate::ServerError;

const TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A cloud's metadata service is on the host's own link: it answers at
/// once, or this host isn't in that cloud.
const METADATA_TIMEOUT: Duration = Duration::from_secs(5);
const METADATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Tries per request: a failed connection, a timeout, an answer cut short,
/// 429 and 5xx are retried; anything else is final.
const ATTEMPTS: u32 = 3;
const FIRST_BACKOFF: Duration = Duration::from_millis(250);
/// Keys and tokens are a few kilobytes at most.
const MAX_ANSWER: usize = 64 * 1024;

/// An answer that wasn't a success.
pub(super) struct Refused<'a> {
    pub status: StatusCode,
    pub request_id: Option<&'a str>,
    pub body: &'a str,
}

/// What a refusal means, in the words of the service that sent it.
pub(super) struct Explained {
    pub message: String,
    /// The service says to try again, whatever the status.
    pub transient: bool,
}

/// Explains a refusal of the named operation.
pub(super) type Explain = fn(&str, &Refused<'_>) -> Explained;

pub(super) struct KmsHttp {
    client: Client,
    /// Names the KMS in error operations: `kms.<name>.<operation>`.
    name: &'static str,
    reference: String,
    timeout: Duration,
    backoff: Duration,
}

impl KmsHttp {
    /// A client for the KMS itself. Its origin decides whether anything but
    /// HTTPS is ever used; only tests give a plain one.
    pub fn new(
        name: &'static str,
        reference: &str,
        origin: &str,
        identity: Option<reqwest::Identity>,
    ) -> Result<Self, ServerError> {
        let mut builder = Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .https_only(origin.starts_with("https://"));
        if let Some(identity) = identity {
            builder = builder.identity(identity);
        }
        Self::build(name, reference, builder, TIMEOUT)
    }

    /// A client for the metadata service of the cloud the server runs in,
    /// which is plain HTTP on a link-local address.
    pub fn metadata(name: &'static str, reference: &str) -> Result<Self, ServerError> {
        let builder = Client::builder()
            .timeout(METADATA_TIMEOUT)
            .connect_timeout(METADATA_CONNECT_TIMEOUT);
        Self::build(name, reference, builder, METADATA_TIMEOUT)
    }

    fn build(
        name: &'static str,
        reference: &str,
        builder: reqwest::ClientBuilder,
        timeout: Duration,
    ) -> Result<Self, ServerError> {
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("tokenless/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ServerError::Config {
                reason: format!(
                    "--root-key-kms {reference}: building the HTTP client failed: {}",
                    e.without_url()
                ),
            })?;
        Ok(Self {
            client,
            name,
            reference: reference.to_string(),
            timeout,
            backoff: if cfg!(test) {
                Duration::from_millis(1)
            } else {
                FIRST_BACKOFF
            },
        })
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }

    pub fn failed(&self, operation: &str, reason: impl std::fmt::Display) -> ControlError {
        ControlError::crypto(
            &format!("kms.{}.{operation}", self.name),
            format!("{} {operation}: {reason}", self.reference),
        )
    }

    /// Sends what `request` builds, again for each try (a signature or a
    /// date may not be reused), and returns the body of a success.
    pub async fn send(
        &self,
        operation: &str,
        explain: Explain,
        request: impl Fn(&Client) -> RequestBuilder,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let mut wait = self.backoff;
        let mut attempt = 1;
        loop {
            let (reason, transient) = match self.attempt(operation, explain, &request).await {
                Ok(body) => return Ok(body),
                Err(failure) => failure,
            };
            if !transient || attempt == ATTEMPTS {
                return Err(self.failed(operation, reason));
            }
            warn!(
                kms = %self.reference,
                operation,
                attempt,
                reason = %reason,
                "the KMS did not answer; retrying"
            );
            tokio::time::sleep(wait).await;
            wait *= 4;
            attempt += 1;
        }
    }

    /// One try; a failure says why, and whether another may pass.
    async fn attempt(
        &self,
        operation: &str,
        explain: Explain,
        request: impl Fn(&Client) -> RequestBuilder,
    ) -> Result<Zeroizing<Vec<u8>>, (String, bool)> {
        let mut response = request(&self.client).send().await.map_err(|e| {
            let transient = e.is_connect() || e.is_timeout();
            (describe(e, self.timeout), transient)
        })?;
        let status = response.status();
        let request_id = ["x-amzn-requestid", "x-ms-request-id", "x-request-id"]
            .iter()
            .find_map(|name| response.headers().get(*name)?.to_str().ok())
            .map(str::to_string);
        // At full size from the start, so growing leaves no copies behind.
        let mut body = Zeroizing::new(Vec::with_capacity(MAX_ANSWER));
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| (describe(e, self.timeout), true))?
        {
            if body.len() + chunk.len() > MAX_ANSWER {
                return Err((format!("the answer is over {MAX_ANSWER} bytes"), false));
            }
            body.extend_from_slice(&chunk);
        }
        if status.is_success() {
            return Ok(body);
        }
        let explained = explain(
            operation,
            &Refused {
                status,
                request_id: request_id.as_deref(),
                body: &String::from_utf8_lossy(&body),
            },
        );
        let transient = explained.transient
            || status == StatusCode::TOO_MANY_REQUESTS
            || (status.is_server_error() && status != StatusCode::NOT_IMPLEMENTED);
        Err((explained.message, transient))
    }
}

/// `the KMS answered <status>[: <detail>][ (<ids>)][. <hint>]`.
pub(super) fn answered(
    who: &str,
    status: StatusCode,
    detail: Option<&str>,
    ids: &[(&str, Option<&str>)],
    hint: Option<&str>,
) -> String {
    let mut out = format!("{who} answered {status}");
    if let Some(detail) = detail.map(str::trim).filter(|d| !d.is_empty()) {
        out.push_str(": ");
        out.push_str(detail.trim_end_matches('.'));
    }
    let ids: Vec<String> = ids
        .iter()
        .filter_map(|(name, id)| id.map(|id| format!("{name} {id}")))
        .collect();
    if !ids.is_empty() {
        out.push_str(&format!(" ({})", ids.join(", ")));
    }
    if let Some(hint) = hint {
        out.push_str(". ");
        out.push_str(hint);
    }
    out
}
