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
//! server from someone who can act as its OS user: they can use the
//! KMS as the server does.
//!
//! Each KMS is an adapter over [`http::KmsHttp`]: it reads its part of the
//! URI, finds its credential and speaks its API.

mod aws;
mod azure;
mod gcp;
mod http;
mod ovh;
mod scaleway;
#[cfg(test)]
mod testing;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::engine::general_purpose::GeneralPurpose;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokenless_control::envelope::ExternalKey;
use tokenless_control::ControlError;
use zeroize::Zeroizing;

use self::http::KmsHttp;
use crate::ServerError;

/// Looks up an environment variable; an empty one counts as unset.
type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Where the root key lives in a KMS, and the credential to reach it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KmsConfig {
    /// The key, such as
    /// `aws-kms://arn:aws:kms:<region>:<account>:key/<key id>`.
    pub uri: String,
    /// A file holding the token alone: for OVHcloud a personal access token
    /// or a service account's access token, for Scaleway an API key's
    /// secret.
    pub token_file: Option<PathBuf>,
    /// The provider's own kind of credentials file, for AWS, Google Cloud
    /// and Azure. Without it they use the identity of the machine.
    pub credentials_file: Option<PathBuf>,
    /// OVHcloud: an access certificate (PEM), with `client_key`, for mutual
    /// TLS.
    pub client_cert: Option<PathBuf>,
    /// The access certificate's private key (PEM).
    pub client_key: Option<PathBuf>,
}

/// How the server proves itself to an OVHcloud KMS.
enum KmsAuth {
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
    // AWS and Azure name a workload's own credential in the environment.
    connect_with(config, &|name| {
        std::env::var(name).ok().filter(|v| !v.trim().is_empty())
    })
}

fn connect_with(config: &KmsConfig, env: Env<'_>) -> Result<Arc<dyn ExternalKey>, ServerError> {
    let uri = config.uri.trim().trim_end_matches('/');
    let file = config.credentials_file.as_deref();
    let invalid = |reason: String| ServerError::Config {
        reason: format!("--root-key-kms {uri}: {reason}"),
    };
    let rest = |scheme: &str| uri.strip_prefix(scheme);
    let key: Arc<dyn ExternalKey> = if let Some(rest) = rest(aws::SCHEME) {
        warn_if_shared(file);
        Arc::new(aws::AwsKey::from_uri(rest, file, env).map_err(invalid)?)
    } else if let Some(rest) = rest(gcp::SCHEME) {
        warn_if_shared(file);
        Arc::new(gcp::GcpKey::from_uri(rest, file).map_err(invalid)?)
    } else if let Some(rest) = rest(azure::SCHEME) {
        warn_if_shared(file);
        Arc::new(azure::AzureKey::from_uri(rest, file, env).map_err(invalid)?)
    } else if let Some(rest) = rest(ovh::SCHEME) {
        let auth = ovh_auth(config).map_err(invalid)?;
        Arc::new(ovh::OvhKey::from_uri(rest, auth).map_err(invalid)?)
    } else if let Some(rest) = rest(scaleway::SCHEME) {
        let Some(path) = &config.token_file else {
            return Err(invalid(
                "no credential for the KMS; give --kms-token-file <path>, holding an API key's secret".into(),
            ));
        };
        let token = token(path).map_err(invalid)?;
        Arc::new(scaleway::ScalewayKey::from_uri(rest, token).map_err(invalid)?)
    } else {
        return Err(invalid(format!(
            "unsupported KMS; expected {} (AWS), {} (Google Cloud), {} (Azure), {} (OVHcloud) or {} (Scaleway)",
            aws::FORM,
            gcp::FORM,
            azure::FORM,
            ovh::FORM,
            scaleway::FORM
        )));
    };
    Ok(key)
}

fn ovh_auth(config: &KmsConfig) -> Result<KmsAuth, String> {
    match (&config.token_file, &config.client_cert, &config.client_key) {
        (Some(path), None, None) => token(path).map(KmsAuth::Bearer),
        (None, Some(cert), Some(key)) => {
            let read = |path: &Path, what: &str| {
                std::fs::read(path)
                    .map(Zeroizing::new)
                    .map_err(|e| format!("reading {what} {}: {e}", path.display()))
            };
            let mut pem = read(cert, "KMS client certificate")?;
            pem.push(b'\n');
            pem.extend_from_slice(&read(key, "KMS client key")?);
            crate::root_key::warn_if_shared(key, "KMS client key");
            let identity = reqwest::Identity::from_pem(&pem).map_err(|e| {
                format!(
                    "the client certificate {} and key {} could not be loaded: {}",
                    cert.display(),
                    key.display(),
                    e.without_url()
                )
            })?;
            Ok(KmsAuth::Certificate(identity))
        }
        (None, Some(_), None) | (None, None, Some(_)) => {
            Err("--kms-client-cert and --kms-client-key go together".into())
        }
        (None, None, None) => Err(
            "no credential for the KMS; give --kms-token-file <path>, or --kms-client-cert and --kms-client-key".into(),
        ),
        (Some(_), _, _) => {
            Err("give either --kms-token-file or a client certificate, not both".into())
        }
    }
}

/// The one token a file holds.
fn token(path: &Path) -> Result<Zeroizing<String>, String> {
    let token = read_text(path, "KMS token")?;
    crate::root_key::warn_if_shared(path, "KMS token");
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "{} must hold the token alone, on one line",
            path.display()
        ));
    }
    Ok(token)
}

/// A file's text, without the white space around it.
fn read_text(path: &Path, what: &str) -> Result<Zeroizing<String>, String> {
    let text = std::fs::read_to_string(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("reading {what} {}: {e}", path.display()))?;
    Ok(Zeroizing::new(text.trim().to_string()))
}

fn warn_if_shared(file: Option<&Path>) {
    if let Some(path) = file {
        crate::root_key::warn_if_shared(path, "KMS credentials file");
    }
}

/// What OAuth token services answer.
#[derive(Deserialize)]
struct AccessToken {
    access_token: Zeroizing<String>,
}

fn json_body(value: serde_json::Value) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(value.to_string().into_bytes())
}

/// Reads an answer. The error says where it went wrong but quotes nothing,
/// for the answer may hold a key or a token.
fn parse_answer<T: DeserializeOwned>(
    http: &KmsHttp,
    operation: &str,
    answer: &[u8],
) -> Result<T, ControlError> {
    serde_json::from_slice(answer).map_err(|e| {
        http.failed(
            operation,
            format!(
                "the answer is not the JSON this API returns (line {}, column {})",
                e.line(),
                e.column()
            ),
        )
    })
}

/// Decodes bytes an answer carries; none at all is a failure.
fn decode_answer(
    http: &KmsHttp,
    operation: &str,
    engine: &GeneralPurpose,
    value: &str,
) -> Result<Zeroizing<Vec<u8>>, ControlError> {
    match engine.decode(value).map(Zeroizing::new) {
        Ok(bytes) if !bytes.is_empty() => Ok(bytes),
        Ok(_) => Err(http.failed(operation, "the answer is empty")),
        Err(_) => Err(http.failed(operation, "the answer is not valid base64")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> KmsConfig {
        KmsConfig {
            uri: "ovh-okms://eu-west-rbx.okms.ovh.net/0f6e3f86-1c3c-4a4e-9a51-2f4f0d8a0c11/5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b".into(),
            ..KmsConfig::default()
        }
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    fn err(config: &KmsConfig) -> String {
        match connect_with(config, &none) {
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
        let KmsAuth::Bearer(token) = ovh_auth(&c).unwrap() else {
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
        let mut c = config();
        c.uri = "vault://secret/key".into();
        let e = err(&c);
        for expected in [
            "unsupported KMS",
            "aws-kms://",
            "gcp-kms://",
            "azure-kv://",
            "ovh-okms://",
            "scw-kms://",
        ] {
            assert!(e.contains(expected), "{e}");
        }
    }

    #[test]
    fn each_kms_is_reached_through_its_own_uri_and_credential() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "a-token\n").unwrap();
        let key = "5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b";

        // The machine's identity, when no file is given.
        for uri in [
            format!("aws-kms://arn:aws:kms:eu-west-1:111122223333:key/{key}"),
            "gcp-kms://projects/p/locations/europe-west1/keyRings/r/cryptoKeys/k".into(),
            "azure-kv://example.vault.azure.net/root".into(),
        ] {
            let c = KmsConfig {
                // A trailing slash names the same key.
                uri: format!("{uri}/"),
                ..KmsConfig::default()
            };
            assert_eq!(connect_with(&c, &none).unwrap().reference(), uri);
            let c = KmsConfig {
                uri,
                credentials_file: Some(dir.path().join("missing")),
                ..KmsConfig::default()
            };
            assert!(err(&c).contains("missing"), "{}", err(&c));
        }

        let mut c = KmsConfig {
            uri: format!("scw-kms://fr-par/{key}"),
            ..KmsConfig::default()
        };
        assert!(err(&c).contains("--kms-token-file"), "{}", err(&c));
        c.token_file = Some(token);
        assert_eq!(connect_with(&c, &none).unwrap().reference(), c.uri);
    }

    #[test]
    fn an_answer_that_cannot_be_read_is_not_quoted() {
        let http = KmsHttp::metadata("test", "kms://key").unwrap();
        let err = parse_answer::<AccessToken>(&http, "get", br#"{"access_token": ["leaked"]}"#)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("line 1") && !err.contains("leaked"), "{err}");
    }
}
