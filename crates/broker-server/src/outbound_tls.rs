// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! TLS for the HTTPS clients of the server and the CLI other than the
//! proxy and credential tests: the CLI's sign-in and other management API
//! calls, single sign-on, audit webhooks, OpenTelemetry export and update
//! downloads.
//!
//! They trust the Mozilla roots bundled in the binary and the operating
//! system's trust store ([`OsTrustStore::System`]). So a management API or
//! identity provider behind a CA this machine trusts works without a flag,
//! and everything that worked with the bundled roots alone still does. If
//! the store cannot be read in full, a warning is logged once and what
//! could be read is used, with the bundled roots.
//!
//! That is a trade-off. These clients carry secrets: the CLI sends the
//! person's password and authenticator codes (login and step-up), the
//! session or API key, and the service credentials `service add` uploads;
//! the server sends the single sign-on client secret and webhook auth
//! headers. A process that can add a root for the user a client runs as,
//! and can also get onto the network path to the other end, can read them.
//! The clients ignore `HTTPS_PROXY` (except update downloads), so a root
//! alone does not redirect them. The proxy is held to the stricter rule
//! because it sends credentials on its own for every request an agent
//! makes; these send one only when a person acts.
//!
//! Deliberately not here:
//! - the proxy's upstream TLS and credential tests ([`crate::probe`]).
//!   Both send the services' credentials, which an agent must never hold,
//!   and decide whether the upstream is genuine before they do, so they
//!   leave the OS store out: any process running as the same user can add
//!   a root to it. The proxy trusts it only with `node run --trust-os-roots`.
//! - the node API (mTLS, trusting only the node CA) and enrolment (only the
//!   CA pinned by the join token).
//!
//! Build every client with [`client_builder`]: a test fails if a reqwest
//! client is built anywhere else in this crate.

use std::sync::atomic::{AtomicBool, Ordering};

use rustls::pki_types::CertificateDer;
use thiserror::Error;
use tokenless_dataplane::tls::{upstream_tls, OsTrustStore, UpstreamTls, UpstreamTrust};
use tokenless_dataplane::DataPlaneError;
use tracing::{debug, warn};

#[derive(Debug, Error)]
#[error("could not set up TLS for the {client}: {source}")]
pub struct OutboundTlsError {
    /// Which client, e.g. `identity provider client`.
    pub client: &'static str,
    #[source]
    pub source: DataPlaneError,
}

/// The bundled public roots, the OS trust store and `extra_roots`.
pub fn trust(extra_roots: &[CertificateDer<'static>]) -> UpstreamTrust {
    UpstreamTrust {
        public_roots: true,
        os_roots: Some(OsTrustStore::System),
        extra_roots: extra_roots.to_vec(),
    }
}

/// The rustls config for `client`, trusting `trust` (normally [`trust`]).
pub fn tls_config(
    client: &'static str,
    trust: &UpstreamTrust,
) -> Result<UpstreamTls, OutboundTlsError> {
    let tls = upstream_tls(trust).map_err(|source| OutboundTlsError { client, source })?;
    report(client, &tls);
    Ok(tls)
}

/// A reqwest client builder for `client` whose TLS trusts `trust`
/// (normally [`trust`]). The caller adds timeouts, redirects and the rest.
pub fn client_builder(
    client: &'static str,
    trust: &UpstreamTrust,
) -> Result<reqwest::ClientBuilder, OutboundTlsError> {
    Ok(client_builder_from(&tls_config(client, trust)?))
}

/// A reqwest client builder using `tls`, from [`tls_config`]: for several
/// clients that share one config.
pub fn client_builder_from(tls: &UpstreamTls) -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls((*tls.config).clone())
}

/// Logs what `client` trusts, and, once per process, what could not be read
/// from the OS trust store. Some clients are built before logging is set
/// up (the OpenTelemetry exporter), so the warning waits for one built
/// after.
fn report(client: &'static str, tls: &UpstreamTls) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    debug!(
        client,
        public_roots = tls.trust.public_roots,
        extra_roots = tls.trust.extra_roots,
        os_roots = ?tls.trust.os_roots,
        "outbound TLS trust"
    );
    if !tls.os_errors.is_empty()
        && tracing::dispatcher::has_been_set()
        && !WARNED.swap(true, Ordering::Relaxed)
    {
        warn!(
            errors = ?tls.os_errors,
            os_roots = ?tls.trust.os_roots,
            "could not read all of the operating system's trust store; outbound HTTPS trusts the bundled public roots and the roots that could be read"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    /// A local HTTPS server for `localhost` answering 204, and its root.
    async fn https_server() -> (u16, CertificateDer<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let root = CertificateDer::from(cert.cert.der().to_vec());
        let config = tokenless_dataplane::tls::leaf_server_config(
            "localhost",
            vec![root.clone()],
            cert.signing_key.serialize_der(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::clone(&config));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        if tls.read(&mut byte).await.unwrap_or(0) == 0 {
                            return;
                        }
                        head.push(byte[0]);
                    }
                    let _ = tls
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (port, root)
    }

    #[test]
    fn clients_trust_the_bundled_roots_and_the_system_store() {
        let trust = trust(&[]);
        assert!(trust.public_roots);
        assert!(matches!(trust.os_roots, Some(OsTrustStore::System)));
        assert!(trust.extra_roots.is_empty());
    }

    #[test]
    fn os_roots_are_added_to_the_bundled_ones() {
        let cert = rcgen::generate_simple_self_signed(vec!["private-ca.test".to_string()]).unwrap();
        let os_root = CertificateDer::from(cert.cert.der().to_vec());
        let extra = rcgen::generate_simple_self_signed(vec!["extra.test".to_string()]).unwrap();
        let extra = CertificateDer::from(extra.cert.der().to_vec());
        let tls = tls_config(
            "test client",
            &UpstreamTrust {
                os_roots: Some(OsTrustStore::Fixed(vec![os_root])),
                ..super::trust(&[extra])
            },
        )
        .unwrap();
        let bundled = upstream_tls(&UpstreamTrust::public()).unwrap().trust;
        assert!(bundled.public_roots > 0);
        assert_eq!(
            tls.trust.public_roots, bundled.public_roots,
            "the bundled roots are still trusted"
        );
        assert_eq!(tls.trust.os_roots, Some(1));
        assert_eq!(tls.trust.extra_roots, 1);
    }

    /// A server whose CA only the OS store holds is reached by a client
    /// from [`client_builder`], and refused without that store.
    #[tokio::test]
    async fn a_client_reaches_a_server_signed_by_an_os_store_ca() {
        let (port, root) = https_server().await;
        let url = format!("https://localhost:{port}/");
        let with_os = client_builder(
            "test client",
            &UpstreamTrust {
                os_roots: Some(OsTrustStore::Fixed(vec![root])),
                ..trust(&[])
            },
        )
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
        assert_eq!(with_os.get(&url).send().await.unwrap().status(), 204);

        let bundled_only = client_builder(
            "test client",
            &UpstreamTrust {
                os_roots: None,
                ..trust(&[])
            },
        )
        .unwrap()
        .no_proxy()
        .build()
        .unwrap();
        assert!(bundled_only.get(&url).send().await.is_err());
    }

    #[test]
    fn an_unusable_extra_root_names_the_client() {
        let err = client_builder(
            "audit webhook client",
            &trust(&[CertificateDer::from(b"not a certificate".to_vec())]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("audit webhook client"), "{err}");
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// `needle` in `line` as a whole path segment: `Client::new(` but not
    /// `ApiClient::new(`.
    fn calls(line: &str, needle: &str) -> bool {
        line.match_indices(needle).any(|(at, _)| {
            line[..at]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        })
    }

    /// Every HTTPS client in this crate goes through [`client_builder`], so
    /// none can miss the OS store, and only credential tests build upstream
    /// TLS that leaves it out.
    #[test]
    fn every_https_client_in_this_crate_is_built_here() {
        const DIRECT: &[&str] = &[
            "Client::builder(",
            "Client::new(",
            "ClientBuilder::new(",
            "use_preconfigured_tls(",
        ];
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        let mut offenders = Vec::new();
        for path in files {
            let name = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if name == "outbound_tls.rs" {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (n, line) in text.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                let direct = DIRECT.iter().any(|needle| calls(line, needle));
                let bare_upstream = name != "probe.rs" && calls(line, "upstream_client_config(");
                if direct || bare_upstream {
                    offenders.push(format!("src/{name}:{}: {}", n + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "build HTTPS clients with outbound_tls::client_builder:\n{}",
            offenders.join("\n")
        );
    }
}
