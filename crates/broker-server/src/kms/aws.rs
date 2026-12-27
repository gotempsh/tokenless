// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! AWS KMS: a symmetric key, named by its ARN, that encrypts and decrypts
//! through the JSON API (`X-Amz-Target: TrentService.Encrypt`), each
//! request signed with Signature Version 4. The credential is a file, or
//! what AWS gives the place the server runs in: environment keys, a web
//! identity (EKS service accounts), a container's role (ECS, EKS Pod
//! Identity) or an EC2 instance's role.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use ring::{digest, hmac};
use serde::Deserialize;
use serde_json::json;
use tokenless_control::envelope::ExternalKey;
use tokenless_control::ControlError;
use zeroize::Zeroizing;

use super::http::{answered, Explained, KmsHttp, Refused};
use super::{decode_answer, json_body, parse_answer, read_text, Env};
use crate::ServerError;

pub(super) const SCHEME: &str = "aws-kms://";
pub(super) const FORM: &str = "aws-kms://arn:aws:kms:<region>:<account>:key/<key id>";
const CONTENT_TYPE: &str = "application/x-amz-json-1.1";

pub(super) struct AwsKey {
    http: KmsHttp,
    metadata: KmsHttp,
    arn: String,
    region: String,
    origin: String,
    source: Source,
}

#[derive(Clone)]
struct Credentials {
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

/// Where the credential comes from. Temporary ones are fetched for each
/// use: the KMS is asked at start and at rotation only.
enum Source {
    Static(Credentials),
    WebIdentity {
        sts: String,
        token_file: PathBuf,
        role_arn: String,
    },
    Container {
        url: String,
        token: Option<Zeroizing<String>>,
        token_file: Option<PathBuf>,
    },
    Instance {
        origin: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Encrypted {
    ciphertext_blob: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Decrypted {
    key_id: String,
    plaintext: String,
}

/// What the container and instance endpoints answer.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RoleCredentials {
    access_key_id: String,
    secret_access_key: String,
    token: Option<String>,
}

#[derive(Deserialize, Default)]
struct ErrorBody {
    #[serde(rename = "__type")]
    kind: Option<String>,
    #[serde(alias = "Message")]
    message: Option<String>,
}

fn explain(operation: &str, refused: &Refused<'_>) -> Explained {
    let error: ErrorBody = serde_json::from_str(refused.body).unwrap_or_default();
    // `com.amazonaws.kms#AccessDeniedException` or the bare name.
    let kind = error
        .kind
        .as_deref()
        .map(|k| k.rsplit('#').next().unwrap_or(k));
    let hint = match kind {
        Some("AccessDeniedException") => Some(format!(
            "Check that the key policy or an IAM policy allows kms:{} on this key",
            if operation == "encrypt" {
                "Encrypt"
            } else {
                "Decrypt"
            }
        )),
        Some("InvalidSignatureException" | "IncompleteSignatureException") => {
            Some("Check the secret access key, and this host's clock".into())
        }
        Some("UnrecognizedClientException" | "ExpiredTokenException") => {
            Some("Check the credential: it is unknown or has expired".into())
        }
        Some("NotFoundException") => Some("Check the key ARN and its region".into()),
        _ => None,
    };
    let detail = match (kind, error.message.as_deref()) {
        (Some(kind), Some(message)) => Some(format!("{kind}: {message}")),
        (kind, message) => kind.or(message).map(str::to_string),
    };
    Explained {
        message: answered(
            "the KMS",
            refused.status,
            detail.as_deref(),
            &[("request id", refused.request_id)],
            hint.as_deref(),
        ),
        // Sent with status 400.
        transient: matches!(kind, Some("ThrottlingException" | "LimitExceededException")),
    }
}

fn explain_sts(_: &str, refused: &Refused<'_>) -> Explained {
    let detail = match (xml(refused.body, "Code"), xml(refused.body, "Message")) {
        (Some(code), Some(message)) => Some(format!("{code}: {message}")),
        (code, message) => code.or(message).map(str::to_string),
    };
    Explained {
        message: answered(
            "AWS STS",
            refused.status,
            detail.as_deref(),
            &[("request id", refused.request_id)],
            Some("Check the role's trust policy and AWS_ROLE_ARN"),
        ),
        // STS could not reach the identity provider; sent with status 400.
        transient: xml(refused.body, "Code") == Some("IDPCommunicationError"),
    }
}

fn explain_metadata(_: &str, refused: &Refused<'_>) -> Explained {
    Explained {
        message: answered(
            "the AWS credential endpoint",
            refused.status,
            None,
            &[],
            Some("Check that this instance or task has an IAM role"),
        ),
        transient: false,
    }
}

/// The text of the first `<tag>`. STS answers in flat XML whose values
/// need no unescaping.
fn xml<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let (_, rest) = body.split_once(&format!("<{tag}>"))?;
    Some(rest.split_once(&format!("</{tag}>"))?.0.trim())
}

/// The key ARN's partition decides the domain its services live under.
fn dns_suffix(partition: &str) -> Option<&'static str> {
    match partition {
        "aws" | "aws-us-gov" => Some("amazonaws.com"),
        "aws-cn" => Some("amazonaws.com.cn"),
        "aws-eusc" => Some("amazonaws.eu"),
        _ => None,
    }
}

impl AwsKey {
    pub fn from_uri(arn: &str, file: Option<&Path>, env: Env<'_>) -> Result<Self, String> {
        let parts: Vec<&str> = arn.splitn(6, ':').collect();
        let ["arn", partition, "kms", region, account, resource] = parts.as_slice() else {
            return Err("it needs the key's ARN".into());
        };
        let suffix = dns_suffix(partition)
            .ok_or_else(|| format!("the AWS partition '{partition}' is not supported"))?;
        let word =
            |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !word(region) || account.len() != 12 || !account.chars().all(|c| c.is_ascii_digit()) {
            return Err("the ARN has no valid region and 12-digit account".into());
        }
        match resource.split_once('/') {
            Some(("key", id)) if word(id) => {}
            Some(("alias", _)) => {
                return Err(
                    "an alias can be pointed at another key; give the ARN of the key itself".into(),
                )
            }
            _ => return Err("the ARN does not name a key".into()),
        }
        let source = Source::find(file, env, &format!("https://sts.{region}.{suffix}"))?;
        Self::new(
            &format!("https://kms.{region}.{suffix}"),
            arn,
            region,
            source,
        )
        .map_err(|e| e.to_string())
    }

    fn new(origin: &str, arn: &str, region: &str, source: Source) -> Result<Self, ServerError> {
        let reference = format!("{SCHEME}{arn}");
        Ok(Self {
            http: KmsHttp::new("aws", &reference, origin, None)?,
            metadata: KmsHttp::metadata("aws", &reference)?,
            arn: arn.to_string(),
            region: region.to_string(),
            origin: origin.to_string(),
            source,
        })
    }

    async fn credentials(&self) -> Result<Credentials, ControlError> {
        const OP: &str = "credential";
        match &self.source {
            Source::Static(credentials) => Ok(credentials.clone()),
            Source::WebIdentity {
                sts,
                token_file,
                role_arn,
            } => {
                let token = read_text(token_file, "AWS web identity token")
                    .map_err(|e| self.http.failed(OP, e))?;
                let form = Zeroizing::new(
                    url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("Action", "AssumeRoleWithWebIdentity")
                        .append_pair("Version", "2011-06-15")
                        .append_pair("RoleArn", role_arn)
                        .append_pair("RoleSessionName", "tokenless")
                        .append_pair("WebIdentityToken", &token)
                        .finish(),
                );
                let answer = self
                    .http
                    .send(OP, explain_sts, |client| {
                        client
                            .post(format!("{sts}/"))
                            .header("Content-Type", "application/x-www-form-urlencoded")
                            .body(form.to_string())
                    })
                    .await?;
                let text = std::str::from_utf8(&answer).unwrap_or_default();
                match (
                    xml(text, "AccessKeyId"),
                    xml(text, "SecretAccessKey"),
                    xml(text, "SessionToken"),
                ) {
                    (Some(id), Some(secret), Some(session)) => Ok(Credentials {
                        access_key_id: id.to_string(),
                        secret_access_key: Zeroizing::new(secret.to_string()),
                        session_token: Some(Zeroizing::new(session.to_string())),
                    }),
                    _ => Err(self
                        .http
                        .failed(OP, "AWS STS answered without a credential")),
                }
            }
            Source::Container {
                url,
                token,
                token_file,
            } => {
                // The file is rotated under a running task: read it now.
                let token = match token_file {
                    Some(path) => Some(
                        read_text(path, "AWS container token")
                            .map_err(|e| self.http.failed(OP, e))?,
                    ),
                    None => token.clone(),
                };
                let answer = self
                    .metadata
                    .send(OP, explain_metadata, |client| {
                        let request = client.get(url);
                        match &token {
                            Some(token) => request.header("Authorization", token.as_str()),
                            None => request,
                        }
                    })
                    .await?;
                self.role(&answer)
            }
            Source::Instance { origin } => {
                // IMDSv2 only: a token first, then the role, then its keys.
                let token = self
                    .metadata
                    .send(OP, explain_metadata, |client| {
                        client
                            .put(format!("{origin}/latest/api/token"))
                            .header("X-aws-ec2-metadata-token-ttl-seconds", "60")
                    })
                    .await
                    .map_err(|e| {
                        self.http.failed(
                            OP,
                            format!("no --kms-credentials-file, no AWS credential in the environment, and no instance role: {e}"),
                        )
                    })?;
                let token = String::from_utf8_lossy(&token).trim().to_string();
                let roles = format!("{origin}/latest/meta-data/iam/security-credentials/");
                let get = |url: String| {
                    let token = token.clone();
                    async move {
                        self.metadata
                            .send(OP, explain_metadata, |client| {
                                client.get(&url).header("X-aws-ec2-metadata-token", &token)
                            })
                            .await
                    }
                };
                let role = get(roles.clone()).await?;
                let role = String::from_utf8_lossy(&role);
                let role = role.lines().next().unwrap_or_default().trim();
                if role.is_empty() {
                    return Err(self.http.failed(OP, "this instance has no IAM role"));
                }
                let answer = get(format!("{roles}{role}")).await?;
                self.role(&answer)
            }
        }
    }

    fn role(&self, answer: &[u8]) -> Result<Credentials, ControlError> {
        let role: RoleCredentials = parse_answer(&self.http, "credential", answer)?;
        Ok(Credentials {
            access_key_id: role.access_key_id,
            secret_access_key: Zeroizing::new(role.secret_access_key),
            session_token: role.token.map(Zeroizing::new),
        })
    }

    async fn call(
        &self,
        operation: &str,
        target: &str,
        body: serde_json::Value,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let credentials = self.credentials().await?;
        let body = json_body(body);
        let host = self
            .origin
            .split_once("://")
            .map_or(self.origin.as_str(), |(_, host)| host);
        self.http
            .send(operation, explain, |client| {
                let mut request = client.post(format!("{}/", self.origin));
                for (name, value) in sign(
                    &credentials,
                    &self.region,
                    "kms",
                    Utc::now(),
                    &[
                        ("content-type", CONTENT_TYPE),
                        ("host", host),
                        ("x-amz-target", target),
                    ],
                    &body,
                ) {
                    request = request.header(name, value);
                }
                request.body(body.to_vec())
            })
            .await
    }
}

/// Every header of a signed `POST /`: `headers`, the date, the session
/// token if there is one, and the Signature Version 4 authorization.
fn sign(
    credentials: &Credentials,
    region: &str,
    service: &str,
    now: DateTime<Utc>,
    headers: &[(&'static str, &str)],
    body: &[u8],
) -> Vec<(&'static str, String)> {
    let date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let day = &date[..8];
    let mut headers: Vec<(&'static str, String)> =
        headers.iter().map(|(n, v)| (*n, v.to_string())).collect();
    headers.push(("x-amz-date", date.clone()));
    if let Some(token) = &credentials.session_token {
        headers.push(("x-amz-security-token", token.to_string()));
    }
    headers.sort();
    let sha256 = |bytes: &[u8]| hex::encode(digest::digest(&digest::SHA256, bytes));
    let signed = headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "POST\n/\n\n{}\n{signed}\n{}",
        headers
            .iter()
            .map(|(name, value)| format!("{name}:{value}\n"))
            .collect::<String>(),
        sha256(body)
    );
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        sha256(canonical.as_bytes())
    );
    let mac = |key: &[u8], data: &str| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
    };
    let secret = Zeroizing::new(format!("AWS4{}", credentials.secret_access_key.as_str()));
    let key = [day, region, service, "aws4_request"]
        .iter()
        .fold(Zeroizing::new(secret.as_bytes().to_vec()), |key, part| {
            Zeroizing::new(mac(&key, part).as_ref().to_vec())
        });
    let signature = hex::encode(mac(&key, &to_sign));
    headers.push((
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            credentials.access_key_id
        ),
    ));
    headers
}

impl Source {
    /// The file if given, else what the environment names, in the order
    /// AWS's own tools use, else the instance's role.
    fn find(file: Option<&Path>, env: Env<'_>, sts: &str) -> Result<Self, String> {
        if let Some(path) = file {
            let text = read_text(path, "AWS credentials file")?;
            return credentials_file(&text)
                .map(Source::Static)
                .map_err(|e| format!("{}: {e}", path.display()));
        }
        if let Some(id) = env("AWS_ACCESS_KEY_ID") {
            let secret = env("AWS_SECRET_ACCESS_KEY")
                .ok_or("AWS_ACCESS_KEY_ID is set without AWS_SECRET_ACCESS_KEY")?;
            return Ok(Source::Static(Credentials {
                access_key_id: id,
                secret_access_key: Zeroizing::new(secret),
                session_token: env("AWS_SESSION_TOKEN").map(Zeroizing::new),
            }));
        }
        if let (Some(token_file), Some(role_arn)) =
            (env("AWS_WEB_IDENTITY_TOKEN_FILE"), env("AWS_ROLE_ARN"))
        {
            return Ok(Source::WebIdentity {
                sts: sts.to_string(),
                token_file: token_file.into(),
                role_arn,
            });
        }
        let url = match (
            env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
            env("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
        ) {
            (Some(path), _) if path.starts_with('/') => Some(format!("http://169.254.170.2{path}")),
            (Some(_), _) => {
                return Err("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI is not a path".into())
            }
            (None, Some(url)) if container_url_ok(&url) => Some(url),
            (None, Some(_)) => {
                return Err(
                    "AWS_CONTAINER_CREDENTIALS_FULL_URI is neither HTTPS nor a local AWS endpoint"
                        .into(),
                )
            }
            (None, None) => None,
        };
        Ok(match url {
            Some(url) => Source::Container {
                url,
                token: env("AWS_CONTAINER_AUTHORIZATION_TOKEN").map(Zeroizing::new),
                token_file: env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE").map(PathBuf::from),
            },
            None => Source::Instance {
                origin: "http://169.254.169.254".into(),
            },
        })
    }
}

/// Plain HTTP only to this host and the ECS and EKS agents' own addresses.
fn container_url_ok(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    url.scheme() == "https"
        || (url.scheme() == "http"
            && matches!(
                url.host_str(),
                Some(
                    "localhost"
                        | "127.0.0.1"
                        | "[::1]"
                        | "169.254.170.2"
                        | "169.254.170.23"
                        | "[fd00:ec2::23]"
                )
            ))
}

/// The `[default]` profile of a shared credentials file, or its only one.
fn credentials_file(text: &str) -> Result<Credentials, String> {
    let mut profiles: Vec<(&str, Vec<(&str, &str)>)> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            profiles.push((name.trim(), Vec::new()));
        } else if let (Some((name, value)), Some((_, entries))) =
            (line.split_once('='), profiles.last_mut())
        {
            entries.push((name.trim(), value.trim()));
        }
    }
    let entries = match profiles.iter().find(|(name, _)| *name == "default") {
        Some((_, entries)) => entries,
        None => match profiles.as_slice() {
            [(_, entries)] => entries,
            _ => return Err("it has no [default] profile".into()),
        },
    };
    let get = |name: &str| {
        entries
            .iter()
            .find(|(n, v)| *n == name && !v.is_empty())
            .map(|(_, v)| v.to_string())
    };
    match (get("aws_access_key_id"), get("aws_secret_access_key")) {
        (Some(id), Some(secret)) => Ok(Credentials {
            access_key_id: id,
            secret_access_key: Zeroizing::new(secret),
            session_token: get("aws_session_token").map(Zeroizing::new),
        }),
        _ => Err("the profile needs aws_access_key_id and aws_secret_access_key".into()),
    }
}

#[async_trait]
impl ExternalKey for AwsKey {
    fn reference(&self) -> &str {
        self.http.reference()
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        let answer = self
            .call(
                "encrypt",
                "TrentService.Encrypt",
                json!({
                    "KeyId": self.arn,
                    "Plaintext": STANDARD.encode(plaintext),
                    "EncryptionContext": { "tokenless": context },
                }),
            )
            .await?;
        let parsed: Encrypted = parse_answer(&self.http, "encrypt", &answer)?;
        decode_answer(&self.http, "encrypt", &STANDARD, &parsed.ciphertext_blob).map(|b| b.to_vec())
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        let answer = self
            .call(
                "decrypt",
                "TrentService.Decrypt",
                json!({
                    "KeyId": self.arn,
                    "CiphertextBlob": STANDARD.encode(ciphertext),
                    "EncryptionContext": { "tokenless": context },
                }),
            )
            .await?;
        let parsed: Decrypted = parse_answer(&self.http, "decrypt", &answer)?;
        if parsed.key_id != self.arn {
            return Err(self
                .http
                .failed("decrypt", format!("{} answered instead", parsed.key_id)));
        }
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
