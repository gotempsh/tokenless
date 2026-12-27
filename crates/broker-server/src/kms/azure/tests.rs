// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashMap;

use super::super::testing::{body_json, round_trip, serve, text, Seen};
use super::*;

const REFERENCE: &str = "azure-kv://example.vault.azure.net/root";
const RESOURCE: &str = "https://vault.azure.net";

fn key(origin: &str, source: Source) -> AzureKey {
    AzureKey::new(origin, REFERENCE, "root", RESOURCE, source).unwrap()
}

fn secret(origin: &str) -> Source {
    Source::Secret {
        token_url: format!("{origin}/tenant/oauth2/v2.0/token"),
        client_id: "app".into(),
        secret: Zeroizing::new("app-secret".into()),
    }
}

fn token() -> (u16, String) {
    (200, json!({"access_token": "az-token"}).to_string())
}

/// A vault whose key is at version `current`. A signature is the digest
/// and the version that made it.
fn vault(r: &Seen, current: &str) -> (u16, String) {
    let (path, query) = r.path.split_once('?').unwrap();
    assert_eq!(query, "api-version=7.4");
    assert_eq!(r.header("authorization"), Some("Bearer az-token"));
    let kid = |version: &str| format!("https://example.vault.azure.net/keys/root/{version}");
    let parts: Vec<&str> = path.split('/').collect();
    let (version, operation) = match parts.as_slice() {
        ["", "keys", "root"] => {
            assert_eq!(r.method, "GET");
            let bundle = json!({"key": {"kid": kid(current), "kty": "RSA"}});
            return (200, bundle.to_string());
        }
        ["", "keys", "root", version, operation] => (*version, *operation),
        _ => return (404, String::new()),
    };
    let body = body_json(r);
    let value = text(&body["value"]);
    let sign = |digest: &str| URL_SAFE_NO_PAD.encode(format!("{version}|{digest}"));
    let result = match operation {
        "wrapkey" => json!(URL_SAFE_NO_PAD.encode(format!("{version}|{value}"))),
        "sign" => json!(sign(&value)),
        "verify" => json!(sign(&text(&body["digest"])) == value),
        "unwrapkey" => {
            let wrapped = String::from_utf8(URL_SAFE_NO_PAD.decode(value).unwrap()).unwrap();
            json!(wrapped.strip_prefix(&format!("{version}|")).unwrap())
        }
        _ => return (404, String::new()),
    };
    let expected = match operation {
        "sign" | "verify" => "PS256",
        _ => "RSA-OAEP-256",
    };
    assert_eq!(body["alg"], expected);
    (
        200,
        json!({"kid": kid(version), "value": result}).to_string(),
    )
}

fn form(seen: &Seen) -> HashMap<String, String> {
    url::form_urlencoded::parse(&seen.body)
        .into_owned()
        .collect()
}

#[tokio::test]
async fn a_service_principal_wraps_signs_and_unwraps() {
    let (origin, seen) = serve(|r, _| {
        if r.path.starts_with("/tenant/") {
            token()
        } else {
            vault(r, "v1")
        }
    })
    .await;
    round_trip(&key(&origin, secret(&origin))).await;
    let seen = seen.lock().unwrap();
    let form = form(&seen[0]);
    assert_eq!(form["grant_type"], "client_credentials");
    assert_eq!(form["client_id"], "app");
    assert_eq!(form["client_secret"], "app-secret");
    assert_eq!(form["scope"], "https://vault.azure.net/.default");
    // The wrong context stops at the signature: nothing is unwrapped.
    let asked: Vec<&str> = seen
        .iter()
        .map(|r| {
            r.path
                .split('?')
                .next()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(
        asked,
        [
            "token",
            "root",
            "wrapkey",
            "sign",
            "token",
            "verify",
            "unwrapkey",
            "token",
            "verify"
        ]
    );
}

#[tokio::test]
async fn a_value_the_key_did_not_sign_is_never_unwrapped() {
    let (origin, seen) = serve(|r, _| {
        if r.path.starts_with("/tenant/") {
            token()
        } else {
            vault(r, "v1")
        }
    })
    .await;
    let key = key(&origin, secret(&origin));
    let stored = String::from_utf8(key.encrypt(b"instance key", "ctx").await.unwrap()).unwrap();
    let parts: Vec<&str> = stored.split('.').collect();

    // Anyone can wrap a key of their own under the public half.
    let forged = URL_SAFE_NO_PAD.encode(format!("v1|{}", URL_SAFE_NO_PAD.encode("theirs")));
    for changed in [
        format!("{}.{forged}.{}", parts[0], parts[2]),
        format!("v2.{}.{}", parts[1], parts[2]),
    ] {
        let err = key
            .decrypt(changed.as_bytes(), "ctx")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("was not wrapped by this key"), "{err}");
    }
    for malformed in ["", "v1.only", "v1/../x.a.b"] {
        let err = key
            .decrypt(malformed.as_bytes(), "ctx")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not one this vault wrapped"), "{err}");
    }
    assert!(seen
        .lock()
        .unwrap()
        .iter()
        .all(|r| !r.path.contains("unwrapkey")));
}

#[tokio::test]
async fn a_rotated_key_still_unwraps_what_an_older_version_wrapped() {
    let (origin, _) = serve(|r, n| {
        if r.path.starts_with("/tenant/") {
            token()
        } else {
            // The first four requests wrap; the key is rotated after them.
            vault(r, if n < 4 { "v1" } else { "v2" })
        }
    })
    .await;
    let key = key(&origin, secret(&origin));
    let old = key.encrypt(b"instance key", "ctx").await.unwrap();
    let new = key.encrypt(b"instance key", "ctx").await.unwrap();
    assert!(old.starts_with(b"v1.") && new.starts_with(b"v2."));
    for stored in [old, new] {
        let plain = key.decrypt(&stored, "ctx").await.unwrap();
        assert_eq!(plain.as_slice(), b"instance key");
    }
}

#[tokio::test]
async fn a_managed_identity_and_a_workload_identity_get_tokens() {
    let (origin, seen) = serve(|r, _| match r.header("x-identity-header") {
        Some("header-secret") => token(),
        _ if r.path.starts_with("/tenant/") => token(),
        _ => vault(r, "v1"),
    })
    .await;
    let managed = Source::Managed {
        endpoint: format!("{origin}/msi/token"),
        api_version: "2019-08-01",
        header: ("X-IDENTITY-HEADER", Zeroizing::new("header-secret".into())),
        client_id: Some("app".into()),
    };
    key(&origin, managed).encrypt(b"k", "ctx").await.unwrap();
    assert_eq!(
        seen.lock().unwrap()[0].path,
        "/msi/token?api-version=2019-08-01&resource=https%3A%2F%2Fvault.azure.net&client_id=app"
    );

    seen.lock().unwrap().clear();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "federated.jwt\n").unwrap();
    let workload = Source::Workload {
        token_url: format!("{origin}/tenant/oauth2/v2.0/token"),
        client_id: "app".into(),
        token_file: file,
    };
    key(&origin, workload).encrypt(b"k", "ctx").await.unwrap();
    let form = form(&seen.lock().unwrap()[0]);
    assert_eq!(form["client_assertion"], "federated.jwt");
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    assert!(!form.contains_key("client_secret"));
}

#[tokio::test]
async fn refusals_are_explained_without_credentials() {
    let (origin, _) = serve(|_, n| match n {
        0 => (
            401,
            json!({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}).to_string(),
        ),
        1 => token(),
        _ => (
            403,
            json!({"error": {"code": "Forbidden", "message": "Caller is not authorized"}}).to_string(),
        ),
    })
    .await;
    let key = key(&origin, secret(&origin));
    let err = key.encrypt(b"k", "ctx").await.unwrap_err().to_string();
    assert!(
        err.contains("AADSTS7000215: Invalid client secret provided") && !err.contains("Trace ID"),
        "{err}"
    );
    assert!(!err.contains("app-secret"), "{err}");

    let err = key.encrypt(b"k", "ctx").await.unwrap_err().to_string();
    assert!(
        err.contains("Forbidden: Caller is not authorized")
            && err.contains("Key Vault Crypto User")
            && err.contains(REFERENCE),
        "{err}"
    );
    assert!(!err.contains("az-token"), "{err}");
}

#[test]
fn what_is_signed_does_not_run_together() {
    let digest = signed_digest("ctx", "v1", "abc");
    assert_eq!(digest, signed_digest("ctx", "v1", "abc"));
    for other in [
        signed_digest("ctxv", "1", "abc"),
        signed_digest("ctx", "v1a", "bc"),
        signed_digest("other", "v1", "abc"),
    ] {
        assert_ne!(digest, other);
    }
}

fn find(vars: &[(&str, &str)]) -> Source {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Source::find(
        None,
        &|name| vars.get(name).cloned(),
        "https://login.microsoftonline.com",
    )
    .unwrap()
}

#[test]
fn the_credential_is_a_file_or_what_the_platform_gives() {
    let workload = [
        ("AZURE_FEDERATED_TOKEN_FILE", "/t"),
        ("AZURE_TENANT_ID", "tenant"),
        ("AZURE_CLIENT_ID", "app"),
    ];
    match find(&workload) {
        Source::Workload { token_url, .. } => assert_eq!(
            token_url,
            "https://login.microsoftonline.com/tenant/oauth2/v2.0/token"
        ),
        _ => panic!("expected the workload identity"),
    }
    match find(&[("IDENTITY_ENDPOINT", "http://e"), ("IDENTITY_HEADER", "h")]) {
        Source::Managed { endpoint, .. } => assert_eq!(endpoint, "http://e"),
        _ => panic!("expected the app's identity"),
    }
    match find(&[]) {
        Source::Managed {
            endpoint, header, ..
        } => {
            assert!(endpoint.starts_with("http://169.254.169.254/"));
            assert_eq!((header.0, header.1.as_str()), ("Metadata", "true"));
        }
        _ => panic!("expected the machine's identity"),
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sp.json");
    let from = |text: &str| {
        std::fs::write(&path, text).unwrap();
        Source::find(Some(&path), &|_| None, "https://login")
    };
    for text in [
        r#"{"appId":"app","displayName":"x","password":"p","tenant":"t.example.com"}"#,
        r#"{"clientId":"app","clientSecret":"p","tenantId":"t.example.com"}"#,
        r#"{"client_id":"app","client_secret":"p","tenant_id":"t.example.com"}"#,
    ] {
        match from(text).unwrap() {
            Source::Secret {
                token_url,
                client_id,
                ..
            } => {
                assert_eq!(token_url, "https://login/t.example.com/oauth2/v2.0/token");
                assert_eq!(client_id, "app");
            }
            _ => panic!("expected the service principal"),
        }
    }
    assert!(from("{}")
        .err()
        .unwrap()
        .contains("az ad sp create-for-rbac"));
    let bad = r#"{"appId":"app","password":"p","tenant":"a/b"}"#;
    assert!(from(bad).err().unwrap().contains("not an Azure tenant"));
}

#[test]
fn the_uri_names_a_vault_and_a_key() {
    let parse = |rest: &str| AzureKey::from_uri(rest, None, &|_| None);
    let key = parse("Example.vault.azure.net/root").unwrap();
    assert_eq!(key.reference(), REFERENCE);
    assert_eq!(key.key_url, "https://example.vault.azure.net/keys/root");
    assert_eq!(key.resource, RESOURCE);
    assert_eq!(
        parse("example.vault.usgovcloudapi.net/root")
            .unwrap()
            .resource,
        "https://vault.usgovcloudapi.net"
    );
    for (rest, says) in [
        ("example.vault.azure.net", "needs a vault and a key name"),
        ("example.vault.azure.net/root/v1", "without a version"),
        ("vault.azure.net/root", "not an Azure key vault"),
        ("examplevault.azure.net/root", "not an Azure key vault"),
        (
            "example.vault.azure.net.evil.test/root",
            "not an Azure key vault",
        ),
        ("evil.test?.vault.azure.net/root", "not an Azure key vault"),
        ("example.vault.azure.net/a_b", "not a key name"),
    ] {
        let err = parse(rest).err().unwrap();
        assert!(err.contains(says), "{rest}: {err}");
    }
}
