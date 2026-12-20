// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HTTPS to the webhook receivers audit events are sent to.
//!
//! It trusts the bundled public roots (unless turned off), the operating
//! system's trust store and the extra CAs given (see
//! [`crate::outbound_tls`]), follows no redirects, gives up
//! after [`TIMEOUT`], and reads at most [`MAX_REPLY`] of a reply before
//! dropping the connection: only the status matters. Receivers are named by
//! an admin and are often on the internal network (a SIEM), so the egress
//! policy for agents' traffic does not apply here.

use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::CertificateDer;
use tokenless_control::service::audit_export::{WebhookError, WebhookRequest, WebhookTransport};
use tokenless_dataplane::tls::UpstreamTrust;

use crate::error::ServerError;
use crate::outbound_tls;

pub const TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_REPLY: usize = 64 * 1024;

pub struct HttpWebhookTransport {
    http: reqwest::Client,
}

impl HttpWebhookTransport {
    pub fn new(
        use_public_roots: bool,
        extra_roots: &[CertificateDer<'static>],
    ) -> Result<Self, ServerError> {
        let fail = |reason: String| ServerError::Tls {
            listener: "audit webhook client".into(),
            reason,
        };
        let trust = UpstreamTrust {
            public_roots: use_public_roots,
            ..outbound_tls::trust(extra_roots)
        };
        let http = outbound_tls::client_builder("audit webhook client", &trust)
            .map_err(|e| fail(e.source.to_string()))?
            .timeout(TIMEOUT)
            .connect_timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("tokenless/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| fail(e.to_string()))?;
        Ok(Self { http })
    }
}

/// Why a request failed, without its URL: reqwest's messages end with the
/// full URL, and a receiver's path or query may hold an ingest token. Its
/// message names only the kind of failure, so the causes beneath it follow:
/// a refused port, a failed lookup and an untrusted certificate read
/// differently. `timeout` is the client's, for a request that timed out.
pub(crate) fn describe(e: reqwest::Error, timeout: Duration) -> String {
    if e.is_timeout() {
        return format!("no answer within {}s", timeout.as_secs());
    }
    let e = e.without_url();
    let mut reason = if e.is_connect() {
        "could not connect".to_string()
    } else {
        e.to_string()
    };
    let mut last = String::new();
    let mut source = std::error::Error::source(&e);
    while let Some(cause) = source {
        let text = cause.to_string();
        if text != last {
            reason.push_str(": ");
            reason.push_str(&text);
            last = text;
        }
        source = cause.source();
    }
    reason
}

#[async_trait]
impl WebhookTransport for HttpWebhookTransport {
    async fn post(&self, request: WebhookRequest) -> Result<u16, WebhookError> {
        let fail = |reason: String| WebhookError { reason };
        let mut builder = self.http.post(&request.url).body(request.body);
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let mut response = builder
            .send()
            .await
            .map_err(|e| fail(describe(e, TIMEOUT)))?;
        let status = response.status().as_u16();
        // Read a little of the reply so a keep-alive connection can be
        // reused, then stop: a receiver cannot make us buffer more.
        let mut read = 0usize;
        while read < MAX_REPLY {
            match response.chunk().await {
                Ok(Some(chunk)) => read += chunk.len(),
                Ok(None) | Err(_) => break,
            }
        }
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_failure_does_not_quote_the_url() {
        let transport = HttpWebhookTransport::new(true, &[]).unwrap();
        // Nothing listens on port 1.
        let err = transport
            .post(WebhookRequest {
                url: "http://127.0.0.1:1/ingest/PATHTOKEN?key=QUERYTOKEN".into(),
                headers: vec![],
                body: b"{}".to_vec(),
            })
            .await
            .unwrap_err();
        assert!(
            err.reason.starts_with("could not connect"),
            "{}",
            err.reason
        );
        // The cause, not only the kind of failure.
        assert!(
            err.reason.to_ascii_lowercase().contains("refused"),
            "{}",
            err.reason
        );
        assert!(
            !err.reason.contains("TOKEN") && !err.reason.contains("127.0.0.1"),
            "{}",
            err.reason
        );
    }
}
