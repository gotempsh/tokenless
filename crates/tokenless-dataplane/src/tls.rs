// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! rustls configuration. Every config is built with an explicit `ring`
//! provider so nothing depends on a process-wide default.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::DataPlaneError;

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn certs_from_pem(
    context: &str,
    pem: &str,
) -> Result<Vec<CertificateDer<'static>>, DataPlaneError> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DataPlaneError::tls(context, e))?;
    if certs.is_empty() {
        return Err(DataPlaneError::tls(context, "no certificate found in PEM"));
    }
    Ok(certs)
}

pub fn key_from_pem(context: &str, pem: &str) -> Result<PrivateKeyDer<'static>, DataPlaneError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| DataPlaneError::tls(context, e))
}

/// Which roots an upstream TLS client trusts.
///
/// Three sources, each on its own: the Mozilla root set compiled into the
/// binary, the operating system's trust store, and roots named explicitly.
/// The default trusts nothing; [`UpstreamTrust::public`] is what the proxy
/// starts with.
///
/// The proxy decides whether an upstream is genuine before it injects a
/// credential, so it leaves the OS store out unless an operator opts in:
/// any process running as the proxy's user can add a root there (on macOS
/// user trust settings need no admin; `SSL_CERT_FILE` and `SSL_CERT_DIR`
/// need even less) and would then receive the credentials it injects.
/// The control plane's and the CLI's own clients trust it too (see
/// `broker_server::outbound_tls`).
#[derive(Debug, Clone, Default)]
pub struct UpstreamTrust {
    /// The Mozilla root set bundled in the binary (`webpki-roots`).
    pub public_roots: bool,
    /// The operating system's trust store, or `None` not to read it.
    pub os_roots: Option<OsTrustStore>,
    /// Roots named explicitly, e.g. a self-hosted service's private CA.
    pub extra_roots: Vec<CertificateDer<'static>>,
}

impl UpstreamTrust {
    /// The bundled public roots and nothing else.
    pub fn public() -> Self {
        Self {
            public_roots: true,
            ..Self::default()
        }
    }
}

/// Where the operating system's trusted roots come from.
#[derive(Debug, Clone)]
pub enum OsTrustStore {
    /// The platform's store, read once per process: on macOS the system
    /// keychain and the admin and user trust settings, on Linux and the
    /// BSDs the system bundle, on Windows the system store. When
    /// `SSL_CERT_FILE` or `SSL_CERT_DIR` is set, only those are read.
    System,
    /// These roots stand in for the store: for tests, and for an embedder
    /// that reads the store its own way.
    Fixed(Vec<CertificateDer<'static>>),
}

/// What reading an [`OsTrustStore`] gave.
#[derive(Debug, Default)]
pub struct OsRoots {
    pub certs: Vec<CertificateDer<'static>>,
    /// What could not be read. The certificates that could are still used.
    pub errors: Vec<String>,
}

impl OsTrustStore {
    /// Its roots. Never fails: what cannot be read is listed in
    /// [`OsRoots::errors`], for the caller to log.
    pub fn load(&self) -> Arc<OsRoots> {
        static SYSTEM: OnceLock<Arc<OsRoots>> = OnceLock::new();
        match self {
            Self::System => SYSTEM
                .get_or_init(|| {
                    let found = rustls_native_certs::load_native_certs();
                    Arc::new(OsRoots {
                        certs: found.certs,
                        errors: found.errors.iter().map(ToString::to_string).collect(),
                    })
                })
                .clone(),
            Self::Fixed(certs) => Arc::new(OsRoots {
                certs: certs.clone(),
                errors: Vec::new(),
            }),
        }
    }
}

/// What an upstream client ended up trusting, for logs and status. Holds
/// counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TrustSummary {
    /// Bundled public roots added: 0 when they are not trusted.
    pub public_roots: usize,
    /// Explicit roots added.
    pub extra_roots: usize,
    /// Roots added from the OS trust store, or `None` when it is not
    /// trusted. `Some(0)` means it is trusted but gave nothing usable.
    pub os_roots: Option<usize>,
}

/// An upstream client config and what it trusts.
#[derive(Debug, Clone)]
pub struct UpstreamTls {
    pub config: Arc<ClientConfig>,
    pub trust: TrustSummary,
    /// What could not be read from the OS trust store, for the caller to
    /// log; empty when it was read in full or is not trusted.
    pub os_errors: Vec<String>,
}

/// The root store for `trust`. An explicit root that cannot be used is an
/// error; an OS root that cannot is skipped, as stores hold certificates
/// rustls does not accept.
pub fn upstream_roots(
    trust: &UpstreamTrust,
) -> Result<(RootCertStore, TrustSummary, Vec<String>), DataPlaneError> {
    let mut roots = RootCertStore::empty();
    let mut summary = TrustSummary::default();
    if trust.public_roots {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        summary.public_roots = webpki_roots::TLS_SERVER_ROOTS.len();
    }
    let mut os_errors = Vec::new();
    if let Some(store) = &trust.os_roots {
        let os = store.load();
        let (added, _ignored) = roots.add_parsable_certificates(os.certs.iter().cloned());
        summary.os_roots = Some(added);
        os_errors.clone_from(&os.errors);
    }
    for root in &trust.extra_roots {
        roots
            .add(root.clone())
            .map_err(|e| DataPlaneError::tls("upstream extra root", e))?;
    }
    summary.extra_roots = trust.extra_roots.len();
    Ok((roots, summary, os_errors))
}

/// Client config for connecting to upstreams that trusts `trust`.
pub fn upstream_tls(trust: &UpstreamTrust) -> Result<UpstreamTls, DataPlaneError> {
    let (roots, summary, os_errors) = upstream_roots(trust)?;
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| DataPlaneError::tls("upstream client", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(UpstreamTls {
        config: Arc::new(config),
        trust: summary,
        os_errors,
    })
}

/// Client config for connecting to real upstreams: the bundled public
/// roots when `use_public_roots`, and `extra_roots`. Never the OS trust
/// store; see [`upstream_tls`] for that.
pub fn upstream_client_config(
    use_public_roots: bool,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, DataPlaneError> {
    let trust = UpstreamTrust {
        public_roots: use_public_roots,
        os_roots: None,
        extra_roots: extra_roots.to_vec(),
    };
    Ok(upstream_tls(&trust)?.config)
}

/// mTLS client config for the node API: trusts only the node CA.
pub fn mtls_client_config(
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<ClientConfig>, DataPlaneError> {
    let mut roots = RootCertStore::empty();
    for ca in certs_from_pem("node CA", ca_pem)? {
        roots
            .add(ca)
            .map_err(|e| DataPlaneError::tls("node CA", e))?;
    }
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| DataPlaneError::tls("node client", e))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            certs_from_pem("node client certificate", cert_pem)?,
            key_from_pem("node client key", key_pem)?,
        )
        .map_err(|e| DataPlaneError::tls("node client certificate", e))?;
    Ok(Arc::new(config))
}

/// Client config used once, at enrolment: the server chain must contain a
/// CA whose SHA-256 matches the fingerprint embedded in the join token, and
/// the leaf must validate against that CA.
pub fn pinned_client_config(ca_fingerprint: &str) -> Result<Arc<ClientConfig>, DataPlaneError> {
    let provider = provider();
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| DataPlaneError::tls("enrolment client", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCaVerifier {
            fingerprint: ca_fingerprint.to_ascii_lowercase(),
            provider,
        }))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct PinnedCaVerifier {
    fingerprint: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates
            .iter()
            .find(|c| sha256_hex(c.as_ref()) == self.fingerprint)
            .ok_or_else(|| {
                rustls::Error::General(format!(
                    "control plane did not present the CA pinned by the join token ({})",
                    self.fingerprint
                ))
            })?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.clone().into_owned())?;
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(e.to_string()))?;
        inner.verify_server_cert(end_entity, &[], server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Server config presenting one interception leaf certificate.
pub fn leaf_server_config(
    host: &str,
    chain: Vec<CertificateDer<'static>>,
    key_der: Vec<u8>,
) -> Result<Arc<ServerConfig>, DataPlaneError> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| DataPlaneError::tls(host, e))?
        .with_no_client_auth()
        .with_single_cert(
            chain,
            PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(key_der)),
        )
        .map_err(|e| DataPlaneError::tls(host, e))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root() -> CertificateDer<'static> {
        let cert = rcgen::generate_simple_self_signed(vec!["private-ca.test".to_string()]).unwrap();
        CertificateDer::from(cert.cert.der().to_vec())
    }

    fn holds(roots: &RootCertStore, root: &CertificateDer<'static>) -> bool {
        let mut alone = RootCertStore::empty();
        alone.add(root.clone()).unwrap();
        roots.roots.contains(&alone.roots[0])
    }

    #[test]
    fn without_the_os_store_only_the_bundled_and_explicit_roots_are_trusted() {
        let root = test_root();
        let trust = UpstreamTrust {
            extra_roots: vec![root.clone()],
            ..UpstreamTrust::public()
        };
        let (roots, summary, errors) = upstream_roots(&trust).unwrap();
        let bundled = webpki_roots::TLS_SERVER_ROOTS.len();
        assert_eq!(roots.len(), bundled + 1);
        assert!(holds(&roots, &root));
        assert_eq!(
            summary,
            TrustSummary {
                public_roots: bundled,
                extra_roots: 1,
                os_roots: None,
            }
        );
        assert!(errors.is_empty());
    }

    #[test]
    fn the_os_store_adds_its_roots_to_the_bundled_ones() {
        let os_root = test_root();
        let trust = UpstreamTrust {
            os_roots: Some(OsTrustStore::Fixed(vec![os_root.clone()])),
            ..UpstreamTrust::public()
        };
        let (roots, summary, _) = upstream_roots(&trust).unwrap();
        let bundled = webpki_roots::TLS_SERVER_ROOTS.len();
        assert_eq!(roots.len(), bundled + 1);
        assert!(holds(&roots, &os_root));
        assert_eq!(summary.public_roots, bundled);
        assert_eq!(summary.os_roots, Some(1));
    }

    /// OS stores hold certificates rustls cannot use: they are skipped,
    /// counted out, and never stop the client from being built.
    #[test]
    fn an_unusable_os_root_is_skipped_not_fatal() {
        let trust = UpstreamTrust {
            os_roots: Some(OsTrustStore::Fixed(vec![CertificateDer::from(
                b"not a certificate".to_vec(),
            )])),
            ..UpstreamTrust::default()
        };
        let tls = upstream_tls(&trust).unwrap();
        assert_eq!(tls.trust.os_roots, Some(0));
        assert_eq!(tls.trust.public_roots, 0);
    }

    #[test]
    fn an_unusable_explicit_root_is_an_error() {
        let trust = UpstreamTrust {
            extra_roots: vec![CertificateDer::from(b"not a certificate".to_vec())],
            ..UpstreamTrust::default()
        };
        assert!(upstream_tls(&trust).is_err());
    }

    /// The one entry point that never takes an OS store, used where a
    /// credential is sent (credential tests) and by tests.
    #[test]
    fn upstream_client_config_never_reads_the_os_store() {
        let (roots, summary, _) = upstream_roots(&UpstreamTrust::public()).unwrap();
        assert_eq!(summary.os_roots, None);
        assert_eq!(roots.len(), webpki_roots::TLS_SERVER_ROOTS.len());
        assert!(upstream_client_config(true, &[]).is_ok());
    }
}
