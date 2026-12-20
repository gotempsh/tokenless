// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the proxy trusts upstream before it injects a credential. An
//! upstream whose CA only the operating system's trust store holds is
//! refused unless the node opted into that store. The store is injected,
//! so the real one is never read.

use std::sync::atomic::Ordering;

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::testing::{https_echo_authorization_upstream, running_with_config, seen, Running};
use crate::tls::{OsTrustStore, TrustSummary};
use crate::DataPlaneConfig;

/// One intercepted `GET /` to `target` with the session; the whole answer.
async fn get(r: &Running, target: &str) -> String {
    let mut tls = r.intercepted(target, "localhost").await;
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    String::from_utf8_lossy(&answer).into_owned()
}

/// The bundled roots, as a node starts by default, plus an OS store
/// holding `os_store` when it is set.
fn config(os_store: Option<Vec<CertificateDer<'static>>>) -> DataPlaneConfig {
    DataPlaneConfig {
        upstream_os_roots: os_store.map(OsTrustStore::Fixed),
        ..DataPlaneConfig::default()
    }
}

#[test]
fn a_node_does_not_trust_the_os_store_by_default() {
    assert!(DataPlaneConfig::default().upstream_os_roots.is_none());
}

#[tokio::test]
async fn an_upstream_signed_by_an_os_store_ca_is_refused_by_default() {
    // Its CA is one only an OS store would hold, and the node did not
    // opt into that store.
    let (port, _ca) = https_echo_authorization_upstream().await;
    let target = format!("localhost:{port}");
    let r = running_with_config(&target, config(None)).await;
    let trust = r.dp.upstream_trust();
    assert_eq!(trust.os_roots, None);
    assert_eq!(r.dp.status().upstream_trust, trust);

    let answer = get(&r, &target).await;
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(!answer.contains(&seen("Bearer t")), "{answer}");
    assert_eq!(
        r.dp.metrics().upstream_errors_total.load(Ordering::Relaxed),
        1
    );
    r.dp.abort();
}

#[tokio::test]
async fn an_upstream_signed_by_an_os_store_ca_is_accepted_once_opted_in() {
    let (port, ca) = https_echo_authorization_upstream().await;
    let target = format!("localhost:{port}");
    let r = running_with_config(&target, config(Some(vec![ca]))).await;
    let trust = r.dp.upstream_trust();
    assert_eq!(
        trust,
        TrustSummary {
            public_roots: webpki_roots::TLS_SERVER_ROOTS.len(),
            extra_roots: 0,
            os_roots: Some(1),
        }
    );
    assert_eq!(r.dp.status().upstream_trust, trust);

    let answer = get(&r, &target).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains(&seen("Bearer t")), "{answer}");
    r.dp.abort();
}
