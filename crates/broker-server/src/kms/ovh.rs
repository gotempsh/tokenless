// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OVHcloud KMS (OKMS): a symmetric service key that encrypts and decrypts
//! through `POST /api/{okms id}/v1/servicekey/{key id}/encrypt` and
//! `/decrypt` on the KMS's regional host. The plaintext travels base64
//! encoded, the ciphertext comes back as a JWE string, and `context` is
//! authenticated data the decrypt must repeat. The server authenticates
//! with a bearer token (a personal access token or a service account's
//! access token) or an access certificate (mutual TLS).

use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokenless_control::envelope::ExternalKey;
use tokenless_control::ControlError;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::KmsAuth;
use crate::ServerError;

pub(crate) const SCHEME: &str = "ovh-okms://";
const TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Tries per operation: a failed connection, a timeout, 429 and 5xx are
/// retried; anything else is final.
const ATTEMPTS: u32 = 3;
const FIRST_BACKOFF: Duration = Duration::from_millis(250);

/// One service key in an OVHcloud KMS.
pub(crate) struct OvhKey {
    http: reqwest::Client,
    /// `<origin>/api/<okms id>/v1/servicekey/<key id>`.
    key_url: String,
    reference: String,
    bearer: Option<Zeroizing<String>>,
    backoff: Duration,
}

impl std::fmt::Debug for OvhKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OvhKey")
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct EncryptRequest<'a> {
    plaintext: &'a str,
    context: &'a str,
}

#[derive(Deserialize)]
struct EncryptResponse {
    ciphertext: String,
}

#[derive(Serialize)]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    context: &'a str,
}

#[derive(Deserialize)]
struct DecryptResponse {
    plaintext: String,
}

/// The KMS's error body; every field is optional.
#[derive(Deserialize, Default)]
struct ErrorResponse {
    error_id: Option<String>,
    errors: Option<Vec<String>>,
    request_id: Option<String>,
}

fn invalid_uri(uri: &str, reason: &str) -> ServerError {
    ServerError::Config {
        reason: format!(
            "--root-key-kms {uri}: {reason}; expected {SCHEME}<region host>/<okms id>/<key id>, as in {SCHEME}eu-west-rbx.okms.ovh.net/<okms id>/<key id>"
        ),
    }
}

impl OvhKey {
    /// From `ovh-okms://<region host>/<okms id>/<key id>`, always over HTTPS.
    pub(crate) fn from_uri(uri: &str, auth: KmsAuth) -> Result<Self, ServerError> {
        let rest = uri
            .strip_prefix(SCHEME)
            .ok_or_else(|| invalid_uri(uri, "not an OVHcloud KMS key"))?;
        let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
        let [host, okms, key] = parts.as_slice() else {
            return Err(invalid_uri(uri, "it needs a host, a KMS ID and a key ID"));
        };
        let host = host.to_ascii_lowercase();
        let host_ok = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':');
        if !host_ok {
            return Err(invalid_uri(uri, &format!("'{host}' is not a host name")));
        }
        let okms = Uuid::parse_str(okms)
            .map_err(|_| invalid_uri(uri, &format!("the KMS ID '{okms}' is not a UUID")))?;
        let key = Uuid::parse_str(key)
            .map_err(|_| invalid_uri(uri, &format!("the key ID '{key}' is not a UUID")))?;
        let reference = format!("{SCHEME}{host}/{okms}/{key}");
        Self::new(&format!("https://{host}"), okms, key, reference, auth, true)
    }

    fn new(
        origin: &str,
        okms: Uuid,
        key: Uuid,
        reference: String,
        auth: KmsAuth,
        https_only: bool,
    ) -> Result<Self, ServerError> {
        let mut builder = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(https_only)
            .user_agent(concat!("tokenless/", env!("CARGO_PKG_VERSION")));
        let bearer = match auth {
            KmsAuth::Bearer(token) => Some(token),
            KmsAuth::Certificate(identity) => {
                builder = builder.identity(identity);
                None
            }
        };
        let http = builder.build().map_err(|e| ServerError::Config {
            reason: format!(
                "--root-key-kms {reference}: building the HTTP client failed: {}",
                e.without_url()
            ),
        })?;
        Ok(Self {
            http,
            key_url: format!("{origin}/api/{okms}/v1/servicekey/{key}"),
            reference,
            bearer,
            backoff: FIRST_BACKOFF,
        })
    }

    fn failed(&self, operation: &str, reason: impl std::fmt::Display) -> ControlError {
        ControlError::crypto(
            &format!("kms.ovh.{operation}"),
            format!("{} {operation}: {reason}", self.reference),
        )
    }

    /// Posts `body` to `<key>/<operation>` and returns the answer's body,
    /// retrying what may pass on a second try.
    async fn call(
        &self,
        operation: &str,
        body: &Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let url = format!("{}/{operation}", self.key_url);
        let mut wait = self.backoff;
        for attempt in 1..=ATTEMPTS {
            let mut request = self
                .http
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::ACCEPT, "application/json")
                // reqwest keeps its own copy, which is not zeroized.
                .body(body.to_vec());
            if let Some(token) = &self.bearer {
                request = request.bearer_auth(token.as_str());
            }
            let last = attempt == ATTEMPTS;
            let retry = match request.send().await {
                Ok(response) if response.status().is_success() => {
                    let bytes = response.bytes().await.map_err(|e| {
                        self.failed(operation, crate::webhook_transport::describe(e, TIMEOUT))
                    })?;
                    return Ok(Zeroizing::new(bytes.to_vec()));
                }
                Ok(response) => {
                    let status = response.status();
                    let transient = status == reqwest::StatusCode::TOO_MANY_REQUESTS
                        || (status.is_server_error()
                            && status != reqwest::StatusCode::NOT_IMPLEMENTED);
                    if !transient || last {
                        let text = response.text().await.unwrap_or_default();
                        return Err(self.failed(operation, answered(operation, status, &text)));
                    }
                    format!("answered {status}")
                }
                Err(e) => {
                    let transient = e.is_connect() || e.is_timeout();
                    let reason = crate::webhook_transport::describe(e, TIMEOUT);
                    if !transient || last {
                        return Err(self.failed(operation, reason));
                    }
                    reason
                }
            };
            warn!(
                kms = %self.reference,
                operation,
                attempt,
                reason = %retry,
                "the KMS did not answer; retrying"
            );
            tokio::time::sleep(wait).await;
            wait *= 4;
        }
        Err(self.failed(operation, "no attempt was made"))
    }
}

/// Explains a refusal from the KMS, with the IDs its support asks for.
fn answered(operation: &str, status: reqwest::StatusCode, body: &str) -> String {
    let error: ErrorResponse = serde_json::from_str(body).unwrap_or_default();
    let mut out = format!("the KMS answered {status}");
    if let Some(messages) = error.errors.filter(|m| !m.is_empty()) {
        out.push_str(": ");
        out.push_str(&messages.join("; "));
    }
    let ids: Vec<String> = [
        error.error_id.map(|id| format!("error id {id}")),
        error.request_id.map(|id| format!("request id {id}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !ids.is_empty() {
        out.push_str(&format!(" ({})", ids.join(", ")));
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        out.push_str(&format!(
            ". Check the credential, and that its IAM policy allows okms:apikms:serviceKey/{operation} on this key"
        ));
    } else if status == reqwest::StatusCode::NOT_FOUND {
        out.push_str(". Check the KMS ID, the key ID and the region host");
    }
    out
}

#[async_trait]
impl ExternalKey for OvhKey {
    fn reference(&self) -> &str {
        &self.reference
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        let encoded = Zeroizing::new(STANDARD.encode(plaintext));
        let body = Zeroizing::new(
            serde_json::to_vec(&EncryptRequest {
                plaintext: &encoded,
                context,
            })
            .map_err(|e| self.failed("encrypt", e))?,
        );
        let answer = self.call("encrypt", &body).await?;
        let parsed: EncryptResponse = serde_json::from_slice(&answer)
            .map_err(|e| self.failed("encrypt", format!("unexpected answer: {e}")))?;
        if parsed.ciphertext.is_empty() {
            return Err(self.failed("encrypt", "the KMS returned an empty ciphertext"));
        }
        Ok(parsed.ciphertext.into_bytes())
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let ciphertext = std::str::from_utf8(ciphertext)
            .map_err(|_| self.failed("decrypt", "the stored ciphertext is not a JWE string"))?;
        let body = Zeroizing::new(
            serde_json::to_vec(&DecryptRequest {
                ciphertext,
                context,
            })
            .map_err(|e| self.failed("decrypt", e))?,
        );
        let answer = self.call("decrypt", &body).await?;
        let parsed: DecryptResponse = serde_json::from_slice(&answer)
            .map_err(|e| self.failed("decrypt", format!("unexpected answer: {e}")))?;
        let encoded = Zeroizing::new(parsed.plaintext);
        STANDARD
            .decode(encoded.as_bytes())
            .map(Zeroizing::new)
            .map_err(|e| self.failed("decrypt", format!("the plaintext is not base64: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use tokenless_control::envelope::{Envelope, RootKey};
    use tokenless_control::memory::MemoryStore;

    use super::*;

    const OKMS: &str = "0f6e3f86-1c3c-4a4e-9a51-2f4f0d8a0c11";
    const KEY: &str = "5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b";

    /// A KMS stand-in: it "encrypts" by tagging the plaintext with the
    /// context, and can be told to fail its next answers.
    #[derive(Default)]
    struct Mock {
        calls: AtomicUsize,
        fail_next: Mutex<Vec<StatusCode>>,
        seen: Mutex<Vec<(String, Option<String>, Value)>>,
    }

    async fn serve(mock: Arc<Mock>) -> String {
        async fn handle(
            State(mock): State<Arc<Mock>>,
            Path((okms, key, op)): Path<(String, String, String)>,
            headers: HeaderMap,
            Json(body): Json<Value>,
        ) -> (StatusCode, Json<Value>) {
            mock.calls.fetch_add(1, Ordering::SeqCst);
            let auth = headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_string());
            mock.seen
                .lock()
                .unwrap()
                .push((format!("{okms}/{key}/{op}"), auth, body.clone()));
            if let Some(status) = {
                let mut fail = mock.fail_next.lock().unwrap();
                (!fail.is_empty()).then(|| fail.remove(0))
            } {
                return (
                    status,
                    Json(json!({
                        "error_code": 17125377,
                        "error_id": "e-1",
                        "errors": ["not allowed"],
                        "request_id": "r-1"
                    })),
                );
            }
            let context = body["context"].as_str().unwrap_or_default();
            match op.as_str() {
                "encrypt" => {
                    let plaintext = body["plaintext"].as_str().unwrap();
                    (
                        StatusCode::OK,
                        Json(json!({ "ciphertext": format!("jwe.{context}.{plaintext}") })),
                    )
                }
                _ => {
                    let ct = body["ciphertext"].as_str().unwrap();
                    let prefix = format!("jwe.{context}.");
                    match ct.strip_prefix(&prefix) {
                        Some(plaintext) => {
                            (StatusCode::OK, Json(json!({ "plaintext": plaintext })))
                        }
                        None => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({ "errors": ["context mismatch"] })),
                        ),
                    }
                }
            }
        }
        let app = Router::new()
            .route("/api/{okms}/v1/servicekey/{key}/{op}", post(handle))
            .with_state(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn key(origin: &str) -> OvhKey {
        let mut key = OvhKey::new(
            origin,
            Uuid::parse_str(OKMS).unwrap(),
            Uuid::parse_str(KEY).unwrap(),
            format!("{SCHEME}kms.test/{OKMS}/{KEY}"),
            KmsAuth::Bearer(Zeroizing::new("pat-secret".into())),
            false,
        )
        .unwrap();
        key.backoff = Duration::from_millis(1);
        key
    }

    #[tokio::test]
    async fn encrypt_and_decrypt_follow_the_api() {
        let mock = Arc::new(Mock::default());
        let kms = key(&serve(mock.clone()).await);

        let ct = kms.encrypt(b"\x00instance key", "ctx").await.unwrap();
        let plain = kms.decrypt(&ct, "ctx").await.unwrap();
        assert_eq!(plain.as_slice(), b"\x00instance key");
        assert!(kms.decrypt(&ct, "other").await.is_err());

        let seen = mock.seen.lock().unwrap();
        let (path, auth, body) = &seen[0];
        assert_eq!(path, &format!("{OKMS}/{KEY}/encrypt"));
        assert_eq!(auth.as_deref(), Some("Bearer pat-secret"));
        assert_eq!(body["plaintext"], STANDARD.encode(b"\x00instance key"));
        assert_eq!(body["context"], "ctx");
        assert_eq!(seen[1].0, format!("{OKMS}/{KEY}/decrypt"));
    }

    #[tokio::test]
    async fn a_busy_kms_is_retried_and_a_refusal_is_not() {
        let mock = Arc::new(Mock::default());
        let kms = key(&serve(mock.clone()).await);

        mock.fail_next.lock().unwrap().extend([
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::TOO_MANY_REQUESTS,
        ]);
        let ct = kms.encrypt(b"k", "ctx").await.unwrap();
        assert_eq!(mock.calls.load(Ordering::SeqCst), 3);

        mock.calls.store(0, Ordering::SeqCst);
        mock.fail_next.lock().unwrap().push(StatusCode::FORBIDDEN);
        let err = kms.decrypt(&ct, "ctx").await.err().unwrap().to_string();
        assert_eq!(mock.calls.load(Ordering::SeqCst), 1, "a 403 is final");
        assert!(
            err.contains("kms.test")
                && err.contains("403")
                && err.contains("not allowed")
                && err.contains("error id e-1")
                && err.contains("request id r-1")
                && err.contains("okms:apikms:serviceKey/decrypt"),
            "{err}"
        );
        assert!(!err.contains("pat-secret"), "{err}");

        // Three failures in a row give up with the last answer.
        mock.calls.store(0, Ordering::SeqCst);
        mock.fail_next
            .lock()
            .unwrap()
            .extend([StatusCode::BAD_GATEWAY; 3]);
        let err = kms.encrypt(b"k", "ctx").await.err().unwrap().to_string();
        assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
        assert!(err.contains("502"), "{err}");
    }

    #[tokio::test]
    async fn an_unreachable_kms_says_so_without_the_token() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let err = key(&origin)
            .encrypt(b"k", "ctx")
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("could not connect"), "{err}");
        assert!(!err.contains("pat-secret"), "{err}");
    }

    #[tokio::test]
    async fn the_envelope_opens_under_an_ovh_key() {
        let mock = Arc::new(Mock::default());
        let root = RootKey::External(Arc::new(key(&serve(mock.clone()).await)));
        let store = Arc::new(MemoryStore::new());
        let first = Envelope::open_with(&root, store.clone()).await.unwrap();
        let ct = tokenless_control::cipher::SecretCipher::encrypt(
            &first,
            tokenless_control::cipher::KeyScope::Instance,
            b"secret",
            b"",
        )
        .await
        .unwrap();
        let again = Envelope::open_with(&root, store).await.unwrap();
        let plain = tokenless_control::cipher::SecretCipher::decrypt(&again, &ct, b"")
            .await
            .unwrap();
        assert_eq!(plain.as_slice(), b"secret");
        // Create (encrypt + check), then one decrypt per open.
        assert_eq!(mock.calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn the_uri_names_a_host_a_kms_and_a_key() {
        let auth = || KmsAuth::Bearer(Zeroizing::new("t".into()));
        let key = OvhKey::from_uri(
            &format!(
                "{SCHEME}EU-WEST-RBX.okms.ovh.net/{}/{KEY}/",
                OKMS.to_uppercase()
            ),
            auth(),
        )
        .unwrap();
        assert_eq!(
            key.reference(),
            format!("{SCHEME}eu-west-rbx.okms.ovh.net/{OKMS}/{KEY}")
        );
        assert_eq!(
            key.key_url,
            format!("https://eu-west-rbx.okms.ovh.net/api/{OKMS}/v1/servicekey/{KEY}")
        );
        assert_eq!(
            format!("{key:?}"),
            format!("OvhKey {{ reference: \"{}\", .. }}", key.reference())
        );

        for (uri, says) in [
            (
                format!("{SCHEME}host/{OKMS}"),
                "needs a host, a KMS ID and a key ID",
            ),
            (
                format!("{SCHEME}host/nope/{KEY}"),
                "KMS ID 'nope' is not a UUID",
            ),
            (
                format!("{SCHEME}host/{OKMS}/nope"),
                "key ID 'nope' is not a UUID",
            ),
            (format!("{SCHEME}user@host/{OKMS}/{KEY}"), "not a host name"),
            (format!("{SCHEME}/{OKMS}/{KEY}"), "not a host name"),
        ] {
            let err = OvhKey::from_uri(&uri, auth()).err().unwrap().to_string();
            assert!(
                err.contains(says) && err.contains("eu-west-rbx"),
                "{uri}: {err}"
            );
        }
    }
}
