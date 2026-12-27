// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scaleway Key Manager: a symmetric key that encrypts and decrypts through
//! `POST /key-manager/v1alpha1/regions/{region}/keys/{key id}/encrypt` and
//! `/decrypt`, authenticated with an API key's secret in `X-Auth-Token`.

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
use super::{decode_answer, json_body, parse_answer};
use crate::ServerError;

pub(super) const SCHEME: &str = "scw-kms://";
pub(super) const FORM: &str = "scw-kms://<region>/<key id>";
const ORIGIN: &str = "https://api.scaleway.com";

pub(super) struct ScalewayKey {
    http: KmsHttp,
    key_url: String,
    secret_key: Zeroizing<String>,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

#[derive(Deserialize)]
struct Decrypted {
    plaintext: String,
}

#[derive(Deserialize, Default)]
struct ErrorBody {
    message: Option<String>,
}

fn explain(operation: &str, refused: &Refused<'_>) -> Explained {
    let error: ErrorBody = serde_json::from_str(refused.body).unwrap_or_default();
    let hint = match refused.status.as_u16() {
        401 | 403 => Some(format!(
            "Check the API key, and that its IAM policy grants KeyManagerKeyEncrypt and KeyManagerKeyDecrypt in the key's project (it must {operation})"
        )),
        404 => Some("Check the region and the key ID".into()),
        _ => None,
    };
    Explained {
        message: answered(
            "the KMS",
            refused.status,
            error.message.as_deref(),
            &[("request id", refused.request_id)],
            hint.as_deref(),
        ),
        transient: false,
    }
}

impl ScalewayKey {
    pub fn from_uri(rest: &str, secret_key: Zeroizing<String>) -> Result<Self, String> {
        let Some((region, key)) = rest.split_once('/') else {
            return Err("it needs a region and a key ID".into());
        };
        let region_ok = region.split('-').count() == 2
            && region
                .split('-')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase()));
        if !region_ok {
            return Err(format!(
                "'{region}' is not a Scaleway region such as fr-par"
            ));
        }
        let key = Uuid::parse_str(key).map_err(|_| format!("the key ID '{key}' is not a UUID"))?;
        Self::new(ORIGIN, region, key, secret_key).map_err(|e| e.to_string())
    }

    fn new(
        origin: &str,
        region: &str,
        key: Uuid,
        secret_key: Zeroizing<String>,
    ) -> Result<Self, ServerError> {
        let reference = format!("{SCHEME}{region}/{key}");
        Ok(Self {
            http: KmsHttp::new("scaleway", &reference, origin, None)?,
            key_url: format!("{origin}/key-manager/v1alpha1/regions/{region}/keys/{key}"),
            secret_key,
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
                client
                    .post(format!("{}/{operation}", self.key_url))
                    .header("X-Auth-Token", self.secret_key.as_str())
                    .header("Content-Type", "application/json")
                    .body(body.to_vec())
            })
            .await
    }
}

#[async_trait]
impl ExternalKey for ScalewayKey {
    fn reference(&self) -> &str {
        self.http.reference()
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        let answer = self
            .call(
                "encrypt",
                json!({
                    "plaintext": STANDARD.encode(plaintext),
                    "associated_data": STANDARD.encode(context),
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
                    "associated_data": STANDARD.encode(context),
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
mod tests {
    use super::super::testing::{body_json, round_trip, serve, text};
    use super::*;

    const KEY: &str = "5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b";

    fn key(origin: &str) -> ScalewayKey {
        ScalewayKey::new(
            origin,
            "fr-par",
            Uuid::parse_str(KEY).unwrap(),
            Zeroizing::new("scw-secret".into()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn encrypt_and_decrypt_follow_the_api() {
        let (origin, seen) = serve(|r, _| {
            let body = body_json(r);
            let aad = text(&body["associated_data"]);
            if r.path.ends_with("/encrypt") {
                let ct = STANDARD.encode(format!("ct|{aad}|{}", text(&body["plaintext"])));
                (200, json!({"key_id": KEY, "ciphertext": ct}).to_string())
            } else {
                let ct = STANDARD.decode(text(&body["ciphertext"])).unwrap();
                let ct = String::from_utf8(ct).unwrap();
                match ct.strip_prefix(&format!("ct|{aad}|")) {
                    Some(p) => (200, json!({"plaintext": p, "ciphertext": null}).to_string()),
                    None => (
                        400,
                        json!({"message": "invalid associated data"}).to_string(),
                    ),
                }
            }
        })
        .await;
        round_trip(&key(&origin)).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].method, "POST");
        assert_eq!(
            seen[0].path,
            format!("/key-manager/v1alpha1/regions/fr-par/keys/{KEY}/encrypt")
        );
        assert_eq!(seen[0].header("x-auth-token"), Some("scw-secret"));
        assert_eq!(
            body_json(&seen[0])["associated_data"],
            STANDARD.encode("ctx")
        );
    }

    #[tokio::test]
    async fn a_refusal_explains_itself_without_the_secret() {
        let (origin, seen) = serve(|_, _| {
            (
                403,
                json!({"message": "insufficient permissions"}).to_string(),
            )
        })
        .await;
        let err = key(&origin)
            .encrypt(b"k", "ctx")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("insufficient permissions") && err.contains("must encrypt"),
            "{err}"
        );
        assert!(!err.contains("scw-secret"), "{err}");
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_uri_names_a_region_and_a_key() {
        let parse = |rest: &str| ScalewayKey::from_uri(rest, Zeroizing::new("s".into()));
        let ok = parse(&format!("nl-ams/{}", KEY.to_uppercase())).unwrap();
        assert_eq!(ok.reference(), format!("scw-kms://nl-ams/{KEY}"));
        for (rest, says) in [
            (KEY.to_string(), "needs a region"),
            (format!("fr-par.evil/{KEY}"), "not a Scaleway region"),
            ("fr-par/nope".into(), "not a UUID"),
        ] {
            let err = parse(&rest).err().unwrap();
            assert!(err.contains(says), "{rest}: {err}");
        }
    }
}
