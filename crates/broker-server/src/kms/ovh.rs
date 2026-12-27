// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OVHcloud KMS (OKMS): a symmetric service key that encrypts and decrypts
//! through `POST /api/{okms id}/v1/servicekey/{key id}/encrypt` and
//! `/decrypt` on the KMS's regional host. The plaintext travels base64
//! encoded, the ciphertext comes back as a JWE string, and `context` is
//! authenticated data the decrypt must repeat. The server authenticates
//! with a bearer token (a personal access token or a service account's
//! access token) or an access certificate (mutual TLS).

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::json;
use tokenless_control::envelope::ExternalKey;
use tokenless_control::ControlError;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::http::{answered, Explained, KmsHttp, Refused};
use super::{decode_answer, json_body, parse_answer, KmsAuth};
use crate::ServerError;

pub(super) const SCHEME: &str = "ovh-okms://";
pub(super) const FORM: &str = "ovh-okms://<region host>/<okms id>/<key id>";

/// One service key in an OVHcloud KMS.
pub(super) struct OvhKey {
    http: KmsHttp,
    /// `<origin>/api/<okms id>/v1/servicekey/<key id>`.
    key_url: String,
    bearer: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

#[derive(Deserialize)]
struct Decrypted {
    plaintext: String,
}

/// The KMS's error body; every field is optional.
#[derive(Deserialize, Default)]
struct ErrorResponse {
    error_id: Option<String>,
    errors: Option<Vec<String>>,
    request_id: Option<String>,
}

fn explain(operation: &str, refused: &Refused<'_>) -> Explained {
    let error: ErrorResponse = serde_json::from_str(refused.body).unwrap_or_default();
    let hint = match refused.status.as_u16() {
        401 | 403 => Some(format!(
            "Check the credential, and that its IAM policy allows okms:apikms:serviceKey/{operation} on this key"
        )),
        404 => Some("Check the KMS ID, the key ID and the region host".into()),
        _ => None,
    };
    Explained {
        message: answered(
            "the KMS",
            refused.status,
            error.errors.map(|m| m.join("; ")).as_deref(),
            &[
                ("error id", error.error_id.as_deref()),
                ("request id", error.request_id.as_deref()),
            ],
            hint.as_deref(),
        ),
        transient: false,
    }
}

impl OvhKey {
    /// From what follows the scheme, always over HTTPS.
    pub fn from_uri(rest: &str, auth: KmsAuth) -> Result<Self, String> {
        let parts: Vec<&str> = rest.split('/').collect();
        let [host, okms, key] = parts.as_slice() else {
            return Err("it needs a host, a KMS ID and a key ID".into());
        };
        let host = host.to_ascii_lowercase();
        let host_ok = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':');
        if !host_ok {
            return Err(format!("'{host}' is not a host name"));
        }
        let okms =
            Uuid::parse_str(okms).map_err(|_| format!("the KMS ID '{okms}' is not a UUID"))?;
        let key = Uuid::parse_str(key).map_err(|_| format!("the key ID '{key}' is not a UUID"))?;
        let reference = format!("{SCHEME}{host}/{okms}/{key}");
        Self::new(&format!("https://{host}"), okms, key, &reference, auth)
            .map_err(|e| e.to_string())
    }

    fn new(
        origin: &str,
        okms: Uuid,
        key: Uuid,
        reference: &str,
        auth: KmsAuth,
    ) -> Result<Self, ServerError> {
        let (bearer, identity) = match auth {
            KmsAuth::Bearer(token) => (Some(token), None),
            KmsAuth::Certificate(identity) => (None, Some(identity)),
        };
        Ok(Self {
            http: KmsHttp::new("ovh", reference, origin, identity)?,
            key_url: format!("{origin}/api/{okms}/v1/servicekey/{key}"),
            bearer,
        })
    }

    async fn call(
        &self,
        operation: &str,
        body: serde_json::Value,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let body = json_body(body);
        self.http
            .send(operation, explain, |client| {
                let request = client
                    .post(format!("{}/{operation}", self.key_url))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .body(body.to_vec());
                match &self.bearer {
                    Some(token) => request.bearer_auth(token.as_str()),
                    None => request,
                }
            })
            .await
    }
}

#[async_trait]
impl ExternalKey for OvhKey {
    fn reference(&self) -> &str {
        self.http.reference()
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        let answer = self
            .call(
                "encrypt",
                json!({ "plaintext": STANDARD.encode(plaintext), "context": context }),
            )
            .await?;
        let parsed: Encrypted = parse_answer(&self.http, "encrypt", &answer)?;
        if parsed.ciphertext.is_empty() {
            return Err(self
                .http
                .failed("encrypt", "the KMS returned an empty ciphertext"));
        }
        Ok(parsed.ciphertext.into_bytes())
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let ciphertext = std::str::from_utf8(ciphertext).map_err(|_| {
            self.http
                .failed("decrypt", "the stored ciphertext is not a JWE string")
        })?;
        let answer = self
            .call(
                "decrypt",
                json!({ "ciphertext": ciphertext, "context": context }),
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
        OvhKey::new(
            origin,
            Uuid::parse_str(OKMS).unwrap(),
            Uuid::parse_str(KEY).unwrap(),
            &format!("{SCHEME}kms.test/{OKMS}/{KEY}"),
            KmsAuth::Bearer(Zeroizing::new("pat-secret".into())),
        )
        .unwrap()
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

    /// Answers that stop halfway are tried again, and the third is whole.
    #[tokio::test]
    async fn an_answer_cut_short_is_retried() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let body = r#"{"ciphertext":"jwe"}"#;
            for sent in [&body[..5], &body[..5], body] {
                let (mut conn, _) = listener.accept().await.unwrap();
                let _ = conn.read(&mut [0u8; 4096]).await.unwrap();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                conn.write_all(head.as_bytes()).await.unwrap();
                conn.write_all(sent.as_bytes()).await.unwrap();
            }
        });
        let ct = key(&origin).encrypt(b"k", "ctx").await.unwrap();
        assert_eq!(ct, b"jwe");
        server.await.unwrap();
    }

    #[test]
    fn the_uri_names_a_host_a_kms_and_a_key() {
        let parse =
            |rest: &str| OvhKey::from_uri(rest, KmsAuth::Bearer(Zeroizing::new("t".into())));
        let key = parse(&format!(
            "EU-WEST-RBX.okms.ovh.net/{}/{KEY}",
            OKMS.to_uppercase()
        ))
        .unwrap();
        assert_eq!(
            key.reference(),
            format!("{SCHEME}eu-west-rbx.okms.ovh.net/{OKMS}/{KEY}")
        );
        assert_eq!(
            key.key_url,
            format!("https://eu-west-rbx.okms.ovh.net/api/{OKMS}/v1/servicekey/{KEY}")
        );
        for (rest, says) in [
            (
                format!("host/{OKMS}"),
                "needs a host, a KMS ID and a key ID",
            ),
            (format!("host/nope/{KEY}"), "KMS ID 'nope' is not a UUID"),
            (format!("host/{OKMS}/nope"), "key ID 'nope' is not a UUID"),
            (format!("user@host/{OKMS}/{KEY}"), "not a host name"),
            (format!("/{OKMS}/{KEY}"), "not a host name"),
        ] {
            let err = parse(&rest).err().unwrap();
            assert!(err.contains(says), "{rest}: {err}");
        }
    }
}
