// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Google Cloud KMS: a symmetric key that encrypts and decrypts through
//! `POST /v1/{key name}:encrypt` and `:decrypt`, with a short-lived access
//! token: from the metadata service where the server runs in Google Cloud
//! (Compute Engine, GKE, Cloud Run), or for a service account key file.

use std::path::Path;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::PrivatePkcs8KeyDer;
use serde::Deserialize;
use serde_json::json;
use tokenless_control::envelope::ExternalKey;
use tokenless_control::ControlError;
use tokenless_dataplane::tls::pem_problem;
use zeroize::Zeroizing;

use super::http::{answered, Explained, KmsHttp, Refused};
use super::{decode_answer, json_body, parse_answer, read_text, AccessToken};
use crate::ServerError;

pub(super) const SCHEME: &str = "gcp-kms://";
pub(super) const FORM: &str =
    "gcp-kms://projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>";
const ORIGIN: &str = "https://cloudkms.googleapis.com";
const METADATA: &str = "http://metadata.google.internal";
const SCOPE: &str = "https://www.googleapis.com/auth/cloudkms";

pub(super) struct GcpKey {
    http: KmsHttp,
    metadata: KmsHttp,
    key_url: String,
    source: Source,
}

enum Source {
    /// The service account attached to where the server runs.
    Attached {
        origin: String,
    },
    KeyFile(Box<ServiceAccount>),
}

struct ServiceAccount {
    email: String,
    key_id: String,
    key: RsaKeyPair,
    token_uri: String,
}

#[derive(Deserialize)]
struct KeyFile {
    #[serde(rename = "type")]
    kind: String,
    client_email: Option<String>,
    private_key_id: Option<String>,
    private_key: Option<Zeroizing<String>>,
    token_uri: Option<String>,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

#[derive(Deserialize)]
struct Decrypted {
    plaintext: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Deserialize)]
struct ErrorDetail {
    message: String,
}

fn explain(operation: &str, refused: &Refused<'_>) -> Explained {
    let error = serde_json::from_str::<ErrorBody>(refused.body).ok();
    let hint = match refused.status.as_u16() {
        401 | 403 => Some(format!(
            "Check that the service account has roles/cloudkms.cryptoKeyEncrypterDecrypter on this key (it must {operation}), and that the Cloud KMS API is on"
        )),
        404 => Some("Check the project, location, key ring and key".into()),
        _ => None,
    };
    Explained {
        message: answered(
            "the KMS",
            refused.status,
            error.as_ref().map(|e| e.error.message.as_str()),
            &[],
            hint.as_deref(),
        ),
        transient: false,
    }
}

fn explain_token(_: &str, refused: &Refused<'_>) -> Explained {
    #[derive(Deserialize, Default)]
    struct TokenError {
        error: Option<String>,
        error_description: Option<String>,
    }
    let error: TokenError = serde_json::from_str(refused.body).unwrap_or_default();
    Explained {
        message: answered(
            "Google's token service",
            refused.status,
            error.error_description.or(error.error).as_deref(),
            &[],
            Some("Check the service account and its key, and this host's clock"),
        ),
        transient: false,
    }
}

impl GcpKey {
    pub fn from_uri(name: &str, file: Option<&Path>) -> Result<Self, String> {
        let parts: Vec<&str> = name.split('/').collect();
        let ["projects", project, "locations", location, "keyRings", ring, "cryptoKeys", key] =
            parts.as_slice()
        else {
            return Err("it needs the key's full resource name, without a version".into());
        };
        // A project may carry a domain: `example.com:project`.
        let ok = |s: &str| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        };
        if let Some(bad) = [project, location, ring, key].iter().find(|s| !ok(s)) {
            return Err(format!("'{bad}' is not a valid name"));
        }
        let source = match file {
            Some(path) => {
                let text = read_text(path, "Google Cloud service account key")?;
                let account =
                    ServiceAccount::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
                if !account.token_uri.starts_with("https://") {
                    return Err(format!("{}: its token_uri is not HTTPS", path.display()));
                }
                Source::KeyFile(Box::new(account))
            }
            None => Source::Attached {
                origin: METADATA.into(),
            },
        };
        Self::new(ORIGIN, name, source).map_err(|e| e.to_string())
    }

    fn new(origin: &str, name: &str, source: Source) -> Result<Self, ServerError> {
        let reference = format!("{SCHEME}{name}");
        Ok(Self {
            http: KmsHttp::new("gcp", &reference, origin, None)?,
            metadata: KmsHttp::metadata("gcp", &reference)?,
            key_url: format!("{origin}/v1/{name}"),
            source,
        })
    }

    async fn token(&self) -> Result<Zeroizing<String>, ControlError> {
        const OP: &str = "credential";
        let answer = match &self.source {
            Source::Attached { origin } => self
                .metadata
                .send(OP, explain_token, |client| {
                    client
                        .get(format!(
                            "{origin}/computeMetadata/v1/instance/service-accounts/default/token"
                        ))
                        .header("Metadata-Flavor", "Google")
                })
                .await
                .map_err(|e| {
                    self.http.failed(
                        OP,
                        format!("no --kms-credentials-file, and no service account attached to this host: {e}"),
                    )
                })?,
            Source::KeyFile(account) => {
                let form = Zeroizing::new(
                    url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                        .append_pair(
                            "assertion",
                            &account.assertion().map_err(|e| self.http.failed(OP, e))?,
                        )
                        .finish(),
                );
                self.http
                    .send(OP, explain_token, |client| {
                        client
                            .post(&account.token_uri)
                            .header("Content-Type", "application/x-www-form-urlencoded")
                            .body(form.to_string())
                    })
                    .await?
            }
        };
        let token: AccessToken = parse_answer(&self.http, OP, &answer)?;
        Ok(token.access_token)
    }

    async fn call(
        &self,
        operation: &str,
        body: serde_json::Value,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let token = self.token().await?;
        let body = json_body(body);
        self.http
            .send(operation, explain, |client| {
                client
                    .post(format!("{}:{operation}", self.key_url))
                    .bearer_auth(token.as_str())
                    .header("Content-Type", "application/json")
                    .body(body.to_vec())
            })
            .await
    }
}

impl ServiceAccount {
    fn parse(text: &str) -> Result<Self, String> {
        let file: KeyFile = serde_json::from_str(text)
            .map_err(|_| "it is not a Google Cloud credentials file".to_string())?;
        if file.kind != "service_account" {
            return Err(format!(
                "it holds a '{}' credential; only a service_account key is supported",
                file.kind
            ));
        }
        let (Some(email), Some(key_id), Some(pem)) =
            (file.client_email, file.private_key_id, file.private_key)
        else {
            return Err("it lacks client_email, private_key_id or private_key".into());
        };
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
            .map_err(|e| format!("its private key is not PKCS#8 PEM: {}", pem_problem(&e)))?;
        let key = RsaKeyPair::from_pkcs8(der.secret_pkcs8_der())
            .map_err(|e| format!("its private key was rejected: {e}"))?;
        Ok(Self {
            email,
            key_id,
            key,
            token_uri: file
                .token_uri
                .unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
        })
    }

    /// A signed statement the token service trades for an access token.
    fn assertion(&self) -> Result<Zeroizing<String>, String> {
        let now = Utc::now().timestamp();
        let header = json!({ "alg": "RS256", "typ": "JWT", "kid": self.key_id });
        let claims = json!({
            "iss": self.email,
            "scope": SCOPE,
            "aud": self.token_uri,
            "iat": now,
            "exp": now + 600,
        });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .map_err(|_| "signing with the service account key failed".to_string())?;
        Ok(Zeroizing::new(format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(signature)
        )))
    }
}

#[async_trait]
impl ExternalKey for GcpKey {
    fn reference(&self) -> &str {
        self.http.reference()
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        let answer = self
            .call(
                "encrypt",
                json!({
                    "plaintext": STANDARD.encode(plaintext),
                    "additionalAuthenticatedData": STANDARD.encode(context),
                }),
            )
            .await?;
        let parsed: Encrypted = parse_answer(&self.http, "encrypt", &answer)?;
        decode_answer(&self.http, "encrypt", &STANDARD, &parsed.ciphertext).map(|b| b.to_vec())
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let answer = self
            .call(
                "decrypt",
                json!({
                    "ciphertext": STANDARD.encode(ciphertext),
                    "additionalAuthenticatedData": STANDARD.encode(context),
                }),
            )
            .await?;
        let parsed: Decrypted = parse_answer(&self.http, "decrypt", &answer)?;
        decode_answer(
            &self.http,
            "decrypt",
            &STANDARD,
            &Zeroizing::new(parsed.plaintext),
        )
    }
}

#[cfg(test)]
mod tests;
