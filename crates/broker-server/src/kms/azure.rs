// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Azure Key Vault: an RSA key that wraps and unwraps through
//! `POST /keys/{name}/{version}/wrapkey` and `/unwrapkey` (RSA-OAEP-256).
//!
//! A vault holds no symmetric keys, and wrapping under an RSA key takes
//! only its public half: on its own, someone who can write to the database
//! could wrap an instance key of their choosing. So the same key also
//! signs what it wrapped, together with the context and its version
//! (PS256), and the vault verifies that before anything is unwrapped.
//!
//! The stored ciphertext is `<key version>.<wrapped>.<signature>`, the last
//! two base64url. It names the version because Key Vault does not, and an
//! older one must still unwrap after the key is rotated.
//!
//! The access token comes from a service principal file, or what Azure
//! gives the place the server runs in: workload identity (AKS), or a
//! managed identity (App Service, Container Apps, virtual machines).

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::digest;
use serde::Deserialize;
use serde_json::json;
use tokenless_control::envelope::ExternalKey;
use tokenless_control::ControlError;
use zeroize::Zeroizing;

use super::http::{answered, Explain, Explained, KmsHttp, Refused};
use super::{decode_answer, json_body, parse_answer, read_text, AccessToken, Env};
use crate::ServerError;

pub(super) const SCHEME: &str = "azure-kv://";
pub(super) const FORM: &str = "azure-kv://<vault>.vault.azure.net/<key name>";
const API_VERSION: &str = "7.4";
const WRAP: &str = "RSA-OAEP-256";
const SIGN: &str = "PS256";

/// A cloud's vault domain, and where its tokens come from.
struct Cloud {
    vaults: &'static str,
    login: &'static str,
}

/// A token is only ever sent to a host under one of these domains.
const CLOUDS: [Cloud; 3] = [
    Cloud {
        vaults: "vault.azure.net",
        login: "https://login.microsoftonline.com",
    },
    Cloud {
        vaults: "vault.usgovcloudapi.net",
        login: "https://login.microsoftonline.us",
    },
    Cloud {
        vaults: "vault.azure.cn",
        login: "https://login.chinacloudapi.cn",
    },
];

pub(super) struct AzureKey {
    http: KmsHttp,
    metadata: KmsHttp,
    /// `<origin>/keys/<name>`.
    key_url: String,
    /// What tokens are asked for: `https://<vault domain>`.
    resource: String,
    source: Source,
}

enum Source {
    /// An application's secret.
    Secret {
        token_url: String,
        client_id: String,
        secret: Zeroizing<String>,
    },
    /// A token the platform writes to a file, traded for an access token.
    Workload {
        token_url: String,
        client_id: String,
        token_file: PathBuf,
    },
    Managed {
        endpoint: String,
        api_version: &'static str,
        header: (&'static str, Zeroizing<String>),
        client_id: Option<String>,
    },
}

/// As `az ad sp create-for-rbac` prints it, or with Azure's SDK names.
#[derive(Deserialize)]
struct Principal {
    #[serde(alias = "tenantId", alias = "tenant_id")]
    tenant: String,
    #[serde(rename = "appId", alias = "clientId", alias = "client_id")]
    client_id: String,
    #[serde(rename = "password", alias = "clientSecret", alias = "client_secret")]
    secret: Zeroizing<String>,
}

#[derive(Deserialize)]
struct KeyBundle {
    key: KeyId,
}

#[derive(Deserialize)]
struct KeyId {
    kid: String,
}

#[derive(Deserialize)]
struct Operated {
    value: String,
}

#[derive(Deserialize)]
struct Verified {
    value: bool,
}

fn explain(operation: &str, refused: &Refused<'_>) -> Explained {
    #[derive(Deserialize)]
    struct Body {
        error: Detail,
    }
    #[derive(Deserialize)]
    struct Detail {
        code: Option<String>,
        message: Option<String>,
    }
    let error = serde_json::from_str::<Body>(refused.body)
        .ok()
        .map(|b| b.error);
    let detail = error.map(|e| {
        [e.code, e.message]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(": ")
    });
    let hint = match refused.status.as_u16() {
        401 | 403 => Some(format!(
            "Check that the identity has the Key Vault Crypto User role on this key (it must {operation}), and that the vault's firewall lets this host in"
        )),
        404 => Some("Check the vault and the key name".into()),
        _ => None,
    };
    Explained {
        message: answered(
            "the vault",
            refused.status,
            detail.as_deref(),
            &[("request id", refused.request_id)],
            hint.as_deref(),
        ),
        transient: false,
    }
}

fn explain_token(_: &str, refused: &Refused<'_>) -> Explained {
    #[derive(Deserialize, Default)]
    struct Body {
        error: Option<String>,
        error_description: Option<String>,
    }
    let error: Body = serde_json::from_str(refused.body).unwrap_or_default();
    // Entra follows the reason with trace lines.
    let detail = error
        .error_description
        .as_deref()
        .and_then(|d| d.lines().next())
        .or(error.error.as_deref());
    Explained {
        message: answered(
            "Azure's token service",
            refused.status,
            detail,
            &[],
            Some("Check the identity this server runs as"),
        ),
        transient: false,
    }
}

/// Safe as one segment of a URL path.
fn segment(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

impl AzureKey {
    pub fn from_uri(rest: &str, file: Option<&Path>, env: Env<'_>) -> Result<Self, String> {
        let parts: Vec<&str> = rest.split('/').collect();
        let [host, name] = parts.as_slice() else {
            return Err("it needs a vault and a key name, without a version".into());
        };
        let host = host.to_ascii_lowercase();
        let cloud = CLOUDS
            .iter()
            .find(|cloud| {
                host.strip_suffix(cloud.vaults)
                    .and_then(|h| h.strip_suffix('.'))
                    .is_some_and(segment)
            })
            .ok_or_else(|| format!("'{host}' is not an Azure key vault"))?;
        if !segment(name) {
            return Err(format!("'{name}' is not a key name"));
        }
        let source = Source::find(file, env, cloud.login)?;
        Self::new(
            &format!("https://{host}"),
            &format!("{SCHEME}{host}/{name}"),
            name,
            &format!("https://{}", cloud.vaults),
            source,
        )
        .map_err(|e| e.to_string())
    }

    fn new(
        origin: &str,
        reference: &str,
        name: &str,
        resource: &str,
        source: Source,
    ) -> Result<Self, ServerError> {
        Ok(Self {
            http: KmsHttp::new("azure", reference, origin, None)?,
            metadata: KmsHttp::metadata("azure", reference)?,
            key_url: format!("{origin}/keys/{name}"),
            resource: resource.to_string(),
            source,
        })
    }

    async fn token(&self) -> Result<Zeroizing<String>, ControlError> {
        const OP: &str = "credential";
        let explain: Explain = explain_token;
        let answer = match &self.source {
            Source::Secret {
                token_url,
                client_id,
                secret,
            } => {
                self.trade(token_url, client_id, &[("client_secret", secret)])
                    .await?
            }
            Source::Workload {
                token_url,
                client_id,
                token_file,
            } => {
                let token = read_text(token_file, "Azure federated token")
                    .map_err(|e| self.http.failed(OP, e))?;
                self.trade(
                    token_url,
                    client_id,
                    &[
                        (
                            "client_assertion_type",
                            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                        ),
                        ("client_assertion", &token),
                    ],
                )
                .await?
            }
            Source::Managed {
                endpoint,
                api_version,
                header,
                client_id,
            } => self
                .metadata
                .send(OP, explain, |client| {
                    let mut query = vec![
                        ("api-version", *api_version),
                        ("resource", self.resource.as_str()),
                    ];
                    if let Some(id) = client_id {
                        query.push(("client_id", id));
                    }
                    client
                        .get(endpoint)
                        .query(&query)
                        .header(header.0, header.1.as_str())
                })
                .await
                .map_err(|e| {
                    self.http.failed(
                        OP,
                        format!(
                            "no --kms-credentials-file, and no managed identity on this host: {e}"
                        ),
                    )
                })?,
        };
        let token: AccessToken = parse_answer(&self.http, OP, &answer)?;
        Ok(token.access_token)
    }

    async fn trade(
        &self,
        token_url: &str,
        client_id: &str,
        proof: &[(&str, &str)],
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let form = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "client_credentials")
                .append_pair("client_id", client_id)
                .append_pair("scope", &format!("{}/.default", self.resource))
                .extend_pairs(proof)
                .finish(),
        );
        self.http
            .send("credential", explain_token, |client| {
                client
                    .post(token_url)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(form.to_string())
            })
            .await
    }

    async fn operate(
        &self,
        token: &str,
        version: &str,
        operation: &str,
        body: serde_json::Value,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let body = json_body(body);
        self.http
            .send(operation, explain, |client| {
                client
                    .post(format!("{}/{version}/{operation}", self.key_url))
                    .query(&[("api-version", API_VERSION)])
                    .bearer_auth(token)
                    .header("Content-Type", "application/json")
                    .body(body.to_vec())
            })
            .await
    }

    /// The version new values are wrapped under.
    async fn current_version(&self, token: &str) -> Result<String, ControlError> {
        let answer = self
            .http
            .send("get", explain, |client| {
                client
                    .get(&self.key_url)
                    .query(&[("api-version", API_VERSION)])
                    .bearer_auth(token)
            })
            .await?;
        let bundle: KeyBundle = parse_answer(&self.http, "get", &answer)?;
        bundle
            .key
            .kid
            .rsplit('/')
            .next()
            .filter(|v| segment(v))
            .map(str::to_string)
            .ok_or_else(|| self.http.failed("get", "the vault named no key version"))
    }
}

/// What the key signs: each part behind its length, so none runs into the
/// next.
fn signed_digest(context: &str, version: &str, wrapped: &str) -> String {
    let mut hash = digest::Context::new(&digest::SHA256);
    for part in [context, version, wrapped] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(hash.finish())
}

impl Source {
    fn find(file: Option<&Path>, env: Env<'_>, login: &str) -> Result<Self, String> {
        let token_url = |tenant: &str| {
            // An ID or a domain name.
            let ok = !tenant.is_empty()
                && !tenant.starts_with('.')
                && tenant
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
            ok.then(|| format!("{login}/{tenant}/oauth2/v2.0/token"))
                .ok_or_else(|| format!("'{tenant}' is not an Azure tenant"))
        };
        if let Some(path) = file {
            let text = read_text(path, "Azure service principal")?;
            let principal: Principal = serde_json::from_str(&text).map_err(|_| {
                format!(
                    "{} must be JSON with tenant, appId and password, as `az ad sp create-for-rbac` prints it",
                    path.display()
                )
            })?;
            return Ok(Source::Secret {
                token_url: token_url(&principal.tenant)?,
                client_id: principal.client_id,
                secret: principal.secret,
            });
        }
        let client_id = env("AZURE_CLIENT_ID");
        if let (Some(token_file), Some(tenant), Some(client_id)) = (
            env("AZURE_FEDERATED_TOKEN_FILE"),
            env("AZURE_TENANT_ID"),
            client_id.clone(),
        ) {
            return Ok(Source::Workload {
                token_url: token_url(&tenant)?,
                client_id,
                token_file: token_file.into(),
            });
        }
        Ok(match (env("IDENTITY_ENDPOINT"), env("IDENTITY_HEADER")) {
            (Some(endpoint), Some(header)) => Source::Managed {
                endpoint,
                api_version: "2019-08-01",
                header: ("X-IDENTITY-HEADER", Zeroizing::new(header)),
                client_id,
            },
            _ => Source::Managed {
                endpoint: "http://169.254.169.254/metadata/identity/oauth2/token".into(),
                api_version: "2018-02-01",
                header: ("Metadata", Zeroizing::new("true".into())),
                client_id,
            },
        })
    }
}

#[async_trait]
impl ExternalKey for AzureKey {
    fn reference(&self) -> &str {
        self.http.reference()
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        let token = self.token().await?;
        let version = self.current_version(&token).await?;
        let answer = self
            .operate(
                &token,
                &version,
                "wrapkey",
                json!({ "alg": WRAP, "value": URL_SAFE_NO_PAD.encode(plaintext) }),
            )
            .await?;
        let wrapped: Operated = parse_answer(&self.http, "wrapkey", &answer)?;
        let answer = self
            .operate(
                &token,
                &version,
                "sign",
                json!({ "alg": SIGN, "value": signed_digest(context, &version, &wrapped.value) }),
            )
            .await?;
        let signature: Operated = parse_answer(&self.http, "sign", &answer)?;
        Ok(format!("{version}.{}.{}", wrapped.value, signature.value).into_bytes())
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let stored = std::str::from_utf8(ciphertext).unwrap_or_default();
        let parts: Vec<&str> = stored.split('.').collect();
        let (version, wrapped, signature) = match parts.as_slice() {
            [version, wrapped, signature] if segment(version) => (*version, *wrapped, *signature),
            _ => {
                return Err(self.http.failed(
                    "unwrapkey",
                    "the stored value is not one this vault wrapped",
                ))
            }
        };
        let token = self.token().await?;
        let answer = self
            .operate(
                &token,
                version,
                "verify",
                json!({
                    "alg": SIGN,
                    "digest": signed_digest(context, version, wrapped),
                    "value": signature,
                }),
            )
            .await?;
        let verified: Verified = parse_answer(&self.http, "verify", &answer)?;
        if !verified.value {
            return Err(self.http.failed(
                "verify",
                "the stored instance key was not wrapped by this key: its signature is wrong",
            ));
        }
        let answer = self
            .operate(
                &token,
                version,
                "unwrapkey",
                json!({ "alg": WRAP, "value": wrapped }),
            )
            .await?;
        let parsed: Operated = parse_answer(&self.http, "unwrapkey", &answer)?;
        decode_answer(
            &self.http,
            "unwrapkey",
            &URL_SAFE_NO_PAD,
            &Zeroizing::new(parsed.value),
        )
    }
}

#[cfg(test)]
mod tests;
