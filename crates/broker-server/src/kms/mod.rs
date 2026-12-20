// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! External key managers that can hold the root key (`--root-key-kms`).
//!
//! The server asks the KMS to unwrap the instance key once, when it opens
//! the database, and keeps the instance key in memory from then on: data
//! keys and secrets never go to the KMS, and the proxy's request path never
//! waits on it. What this protects is a copy of the data made while the KMS
//! holds the key: without the KMS key such a copy decrypts nothing, and
//! disabling the key in the KMS cuts off every such copy at once. Moving an
//! existing server's key here re-wraps the instance key without replacing
//! it, so the old root key still opens copies from before the move, and
//! through them the secrets of later copies. It does not protect a running
//! server from someone who can act as its OS user: they hold the same KMS
//! credential the server does.

mod ovh;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokenless_control::envelope::ExternalKey;
use zeroize::Zeroizing;

use crate::ServerError;

/// The schemes `--root-key-kms` understands, for error messages.
const SUPPORTED: &str = "ovh-okms://<region host>/<okms id>/<key id> (OVHcloud KMS)";

/// Where the root key lives in a KMS, and the credential to reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsConfig {
    /// The key, such as
    /// `ovh-okms://eu-west-rbx.okms.ovh.net/<okms id>/<key id>`.
    pub uri: String,
    /// A file holding a bearer token: an OVHcloud personal access token,
    /// or a service account's access token.
    pub token_file: Option<PathBuf>,
    /// An access certificate (PEM), with `client_key`, for mutual TLS.
    pub client_cert: Option<PathBuf>,
    /// The access certificate's private key (PEM).
    pub client_key: Option<PathBuf>,
}

/// How the server proves itself to the KMS.
pub(crate) enum KmsAuth {
    Bearer(Zeroizing<String>),
    Certificate(reqwest::Identity),
}

impl std::fmt::Debug for KmsAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KmsAuth::Bearer(_) => f.write_str("Bearer(***)"),
            KmsAuth::Certificate(_) => f.write_str("Certificate(***)"),
        }
    }
}

/// Reads the credential and builds the client for `config.uri`. Nothing
/// is sent to the KMS until the key is used.
pub fn connect(config: &KmsConfig) -> Result<Arc<dyn ExternalKey>, ServerError> {
    let auth = read_auth(config)?;
    if config.uri.starts_with(ovh::SCHEME) {
        return Ok(Arc::new(ovh::OvhKey::from_uri(&config.uri, auth)?));
    }
    Err(ServerError::Config {
        reason: format!(
            "--root-key-kms {}: unsupported KMS; expected {SUPPORTED}",
            config.uri
        ),
    })
}

fn read_auth(config: &KmsConfig) -> Result<KmsAuth, ServerError> {
    let invalid = |reason: String| ServerError::Config {
        reason: format!("--root-key-kms {}: {reason}", config.uri),
    };
    match (&config.token_file, &config.client_cert, &config.client_key) {
        (Some(path), None, None) => {
            let text = read_private(path, "KMS token")?;
            let token = std::str::from_utf8(&text)
                .map_err(|_| invalid(format!("the token in {} is not text", path.display())))?
                .trim();
            if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(invalid(format!(
                    "{} must hold the token alone, on one line",
                    path.display()
                )));
            }
            Ok(KmsAuth::Bearer(Zeroizing::new(token.to_string())))
        }
        (None, Some(cert), Some(key)) => {
            let mut pem = Zeroizing::new(std::fs::read(cert).map_err(|e| {
                ServerError::io(format!("reading KMS client certificate {}", cert.display()), e)
            })?);
            pem.push(b'\n');
            pem.extend_from_slice(&read_private(key, "KMS client key")?);
            let identity = reqwest::Identity::from_pem(&pem).map_err(|e| {
                invalid(format!(
                    "the client certificate {} and key {} could not be loaded: {}",
                    cert.display(),
                    key.display(),
                    e.without_url()
                ))
            })?;
            Ok(KmsAuth::Certificate(identity))
        }
        (None, Some(_), None) | (None, None, Some(_)) => Err(invalid(
            "--kms-client-cert and --kms-client-key go together".into(),
        )),
        (None, None, None) => Err(invalid(
            "no credential for the KMS; give --kms-token-file <path>, or --kms-client-cert and --kms-client-key".into(),
        )),
        (Some(_), _, _) => Err(invalid(
            "give either --kms-token-file or a client certificate, not both".into(),
        )),
    }
}

/// Reads a credential file, warning when others can read it.
fn read_private(path: &Path, what: &str) -> Result<Zeroizing<Vec<u8>>, ServerError> {
    let bytes = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| ServerError::io(format!("reading {what} {}", path.display()), e))?,
    );
    crate::root_key::warn_if_shared(path, what);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> KmsConfig {
        KmsConfig {
            uri: "ovh-okms://eu-west-rbx.okms.ovh.net/0f6e3f86-1c3c-4a4e-9a51-2f4f0d8a0c11/5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b".into(),
            token_file: None,
            client_cert: None,
            client_key: None,
        }
    }

    fn err(config: &KmsConfig) -> String {
        match connect(config) {
            Ok(_) => panic!("expected an error"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn a_token_file_holds_one_token() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let mut c = config();
        c.token_file = Some(path.clone());

        assert!(err(&c).contains("reading KMS token"));
        std::fs::write(&path, "  \n").unwrap();
        assert!(err(&c).contains("must hold the token alone"));
        std::fs::write(&path, "two words\n").unwrap();
        assert!(err(&c).contains("must hold the token alone"));
        std::fs::write(&path, "pat-123\n").unwrap();
        connect(&c).unwrap();
        let KmsAuth::Bearer(token) = read_auth(&c).unwrap() else {
            panic!("expected a bearer token")
        };
        assert_eq!(token.as_str(), "pat-123");
        assert_eq!(format!("{:?}", KmsAuth::Bearer(token)), "Bearer(***)");
    }

    #[test]
    fn exactly_one_credential_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = config();
        assert!(err(&c).contains("no credential for the KMS"));

        c.client_cert = Some(dir.path().join("cert.pem"));
        assert!(err(&c).contains("go together"));
        c.client_cert = None;
        c.client_key = Some(dir.path().join("key.pem"));
        assert!(err(&c).contains("go together"));

        c.token_file = Some(dir.path().join("token"));
        c.client_cert = Some(dir.path().join("cert.pem"));
        assert!(err(&c).contains("not both"));
    }

    #[test]
    fn a_broken_client_certificate_names_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, "not a certificate").unwrap();
        std::fs::write(&key, "not a key").unwrap();
        let mut c = config();
        c.client_cert = Some(cert);
        c.client_key = Some(key);
        let e = err(&c);
        assert!(
            e.contains("cert.pem") && e.contains("key.pem") && e.contains("could not be loaded"),
            "{e}"
        );
    }

    #[test]
    fn an_unknown_kms_lists_the_supported_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "pat-123").unwrap();
        let mut c = config();
        c.token_file = Some(path);
        c.uri = "aws-kms://arn:aws:kms:eu-west-1:1:key/x".into();
        let e = err(&c);
        assert!(
            e.contains("unsupported KMS") && e.contains("ovh-okms://"),
            "{e}"
        );
    }
}
