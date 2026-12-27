// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashMap;

use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use serde_json::Value;

use super::super::testing::{body_json, round_trip, serve, text, Seen};
use super::*;

const NAME: &str = "projects/example/locations/europe-west1/keyRings/tokenless/cryptoKeys/root";
/// An RSA key made for these tests and used nowhere else (PKCS#8, base64).
const TEST_KEY: &str = "\
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCn9KOvsd+TxRIUfClEU1O/x+XCKC/JqFC1hILQ\
    WK+pMhleozo8jthgkmxwbLa8VslM6UpTudhL6wc5KHhMlwqx1+HAJ6+sBtrZkNkizFUvDQcqqTrHL9b0p4HjtxJd\
    c3+J+SkpUBHdaRJkTqt8yFmztwIJtSEE1bW271mrh0XR7MLhB4dwSmYHaZhCcMl2+BeW3GEDE8/QPzBKbAQodmGF\
    SYldhHp1ZCX5ULs+aQPzPV86NNfAHDwVNO58gjPF8Bo+lAgDI1Q5xr4juYHqqrPvNm2891WHEHc95BFrGp28Enaq\
    LlwyA9y+bm0lLcg2kq/odeiS/rxY62J+Xk3sYtJLAgMBAAECggEAHgd1+rRVUqDSFjqK0E4Ls8bkU/4GaUpAP+wU\
    zXaF1b0A3zRU9b3efwm+/KzbUTo9HJS7dtPMEerQLE6Jj7wTq+96y/XsiVfiajLlN70L3/E23lBKk5GAn9aROSsi\
    y/WaEIutadcIkqs2IBwWuiVCMIkggqbRZAFnz3Dk+e+iMqGVG5EYPxn6swFYjFV++PWrZYK0kA4rpR195ginkB4D\
    BDvxThVVOKmlJchg80QA69W00tDfIZ2v+twW7C697wdkG9iMVHm+GWca59X58MjaNDb3cx9T4SmFXHcOzNpQpY4Y\
    H2UCTUjRVg8Qb7yQANmWZ3oskeo4wAnNOdy9OCpThQKBgQDplBVifvcMMWhXhO/89BmNE/8PnpHtBLdqOIGOOYbO\
    7vskOoHDX1ASUTTQazVyuGM2JcaNMYXk1LtDM7kQZPZhgEdmNtQuDJZml0YDMVBmPZvnM+LM5pFDyF/Es5Sj6dMO\
    t+GxmEZNK1Ke1ruP78vbOJ3o/hWMbc6N3sUMpCMKdQKBgQC4E/Oqs2Hte5kolW78gCVrA4uHlH2cPiEZrjDoBt5J\
    xkB3YQWuB83MB9sZ4bhgCxy83ir60DMjsLof24WdjlL6Ls+203DbwpyJKn0ifQku8RQJ5IGyDOKj4GLr7Dpy0QTZ\
    tR+GXBsIjwwQkyKfoPY8FFz2U8bRM/7LkGHsjFNRvwKBgQCtvNsHL18874coChaj9UEIIcaHbLAoN2jiFnOvQXTX\
    eQTO1sHse3nIliSNniDcWvBYt1JvdVWddupvOwq9eguVTGBPVBsQwYYhewW1nDmsQsky+PIK7LlCTMmHOvglz+eQ\
    PBAhFB2+iqniweAzWO8t+XfjdRK8KHUKK5gwJep2fQKBgDmyl0fEHkfP2/vqivU+PXxDijKfCpg0qS9heBbiQD6j\
    k4VXte4MqCbxt21vYNlJ4mIYySQAqmbfeBeQOVtfRwcAMT8/GzrmzyX3WW27/2rlScCoDTb/7vIq3RbR3qgqd/i9\
    WvpEWHzgSYnQdKPQUh4Wy+Sx8bmVMKIhyW/ZtCwFAoGAVjaN9KPeOeVhSiA+lmou2wWcCaWRO7+4qvqe8PIm3Pjd\
    JREQw84tNs2ysaAF152xBw9nDaKOPl9uVcm5D5vKczk7CA1WGy+6Nnxn+NX0b1ZXdG0WQOdGVK6kCny/9mSvGbYD\
    1VDJCkaRVrqFU67VW2QSCICi94rG7qZfpPnr00Y=";

fn key_file(token_uri: &str) -> String {
    json!({
        "type": "service_account",
        "client_email": "tokenless@example.iam.gserviceaccount.com",
        "private_key_id": "kid-1",
        "private_key": format!(
            "-----BEGIN PRIVATE KEY-----\n{TEST_KEY}\n-----END PRIVATE KEY-----\n"
        ),
        "token_uri": token_uri,
    })
    .to_string()
}

/// A KMS that binds the ciphertext to the authenticated data.
fn kms(r: &Seen) -> (u16, String) {
    let body = body_json(r);
    let aad = text(&body["additionalAuthenticatedData"]);
    if r.path.ends_with(":encrypt") {
        let ct = STANDARD.encode(format!("{aad}|{}", text(&body["plaintext"])));
        (200, json!({"name": NAME, "ciphertext": ct}).to_string())
    } else {
        let ct = STANDARD.decode(text(&body["ciphertext"])).unwrap();
        match String::from_utf8(ct)
            .unwrap()
            .strip_prefix(&format!("{aad}|"))
        {
            Some(p) => (200, json!({"plaintext": p}).to_string()),
            None => (
                400,
                json!({"error": {"message": "Decryption failed"}}).to_string(),
            ),
        }
    }
}

#[tokio::test]
async fn an_attached_service_account_encrypts_and_decrypts() {
    let (origin, seen) = serve(|r, _| {
        if !r.path.starts_with("/computeMetadata/") {
            return kms(r);
        }
        match r.header("metadata-flavor") {
            Some("Google") => (
                200,
                json!({"access_token": "ya29.x", "expires_in": 3599}).to_string(),
            ),
            _ => (403, String::new()),
        }
    })
    .await;
    let source = Source::Attached {
        origin: origin.clone(),
    };
    round_trip(&GcpKey::new(&origin, NAME, source).unwrap()).await;
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[0].path,
        "/computeMetadata/v1/instance/service-accounts/default/token"
    );
    assert_eq!(seen[1].path, format!("/v1/{NAME}:encrypt"));
    assert_eq!(seen[1].header("authorization"), Some("Bearer ya29.x"));
    assert_eq!(
        body_json(&seen[1])["additionalAuthenticatedData"],
        STANDARD.encode("ctx")
    );
    assert_eq!(seen[3].path, format!("/v1/{NAME}:decrypt"));
}

#[tokio::test]
async fn a_service_account_key_is_traded_for_a_token() {
    let (origin, seen) = serve(|r, n| match n {
        0 => (200, json!({"access_token": "ya29.sa"}).to_string()),
        1 => kms(r),
        _ => (
            400,
            json!({"error": "invalid_grant", "error_description": "Invalid JWT Signature."})
                .to_string(),
        ),
    })
    .await;
    let token_uri = format!("{origin}/token");
    let account = ServiceAccount::parse(&key_file(&token_uri)).unwrap();
    let public = account.key.public().as_ref().to_vec();
    let key = GcpKey::new(&origin, NAME, Source::KeyFile(Box::new(account))).unwrap();
    key.encrypt(b"k", "ctx").await.unwrap();
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[1].header("authorization"), Some("Bearer ya29.sa"));
        let form: HashMap<String, String> = url::form_urlencoded::parse(&seen[0].body)
            .into_owned()
            .collect();
        assert_eq!(
            form["grant_type"],
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        );
        let (signed, signature) = form["assertion"].rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
            .verify(
                signed.as_bytes(),
                &URL_SAFE_NO_PAD.decode(signature).unwrap(),
            )
            .unwrap();
        let part = |part: &str| -> Value {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
        };
        let (header, claims) = signed.split_once('.').unwrap();
        assert_eq!(
            part(header),
            json!({"alg": "RS256", "typ": "JWT", "kid": "kid-1"})
        );
        let claims = part(claims);
        assert_eq!(claims["iss"], "tokenless@example.iam.gserviceaccount.com");
        assert_eq!(claims["scope"], SCOPE);
        assert_eq!(claims["aud"], token_uri);
        assert_eq!(
            claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
            600
        );
    }
    let err = key.encrypt(b"k", "ctx").await.unwrap_err().to_string();
    assert!(
        err.contains("Google's token service answered 400")
            && err.contains("Invalid JWT Signature"),
        "{err}"
    );
}

#[tokio::test]
async fn a_refusal_names_the_role_and_not_the_token() {
    let (origin, _) = serve(|_, n| match n {
        0 => (200, json!({"access_token": "ya29.x"}).to_string()),
        _ => (
            403,
            json!({"error": {"code": 403, "message": "Permission denied on resource", "status": "PERMISSION_DENIED"}}).to_string(),
        ),
    })
    .await;
    let source = Source::Attached {
        origin: origin.clone(),
    };
    let key = GcpKey::new(&origin, NAME, source).unwrap();
    let err = key.encrypt(b"k", "ctx").await.unwrap_err().to_string();
    assert!(
        err.contains("Permission denied on resource")
            && err.contains("roles/cloudkms.cryptoKeyEncrypterDecrypter")
            && err.contains(NAME),
        "{err}"
    );
    assert!(!err.contains("ya29"), "{err}");
}

#[test]
fn only_a_service_account_key_is_accepted() {
    let edited = |field: &str, value: Value| {
        let mut file: Value = serde_json::from_str(&key_file("https://t")).unwrap();
        file[field] = value;
        file.to_string()
    };
    for (text, says) in [
        ("{}".to_string(), "not a Google Cloud credentials file"),
        (
            edited("type", "external_account".into()),
            "holds a 'external_account' credential",
        ),
        (edited("client_email", Value::Null), "lacks client_email"),
        (edited("private_key", "nope".into()), "not PKCS#8 PEM"),
    ] {
        let err = ServiceAccount::parse(&text).err().unwrap();
        assert!(err.contains(says), "{err}");
    }
    // The signed statement must not travel in the clear.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sa.json");
    std::fs::write(&path, key_file("http://token.example.com/")).unwrap();
    let err = GcpKey::from_uri(NAME, Some(&path)).err().unwrap();
    assert!(err.contains("token_uri is not HTTPS"), "{err}");
    std::fs::write(&path, key_file("https://token.example.com/")).unwrap();
    assert!(GcpKey::from_uri(NAME, Some(&path)).is_ok());
}

/// A template or an environment variable often turns the key's line breaks
/// into the two characters `\\n`, or into spaces.
#[test]
fn a_key_without_its_line_breaks_is_not_quoted() {
    let mut file: Value = serde_json::from_str(&key_file("https://t")).unwrap();
    let pem = text(&file["private_key"]);
    let secret = format!("{:?}", &TEST_KEY.as_bytes()[..12]);
    let secret = secret.trim_matches(['[', ']']);
    for broken in [pem.replace('\n', "\\n"), pem.replace('\n', " ")] {
        for end in ["", "\n"] {
            file["private_key"] = format!("{broken}{end}").into();
            let err = ServiceAccount::parse(&file.to_string()).err().unwrap();
            assert!(err.contains("line breaks are intact"), "{err}");
            assert!(
                !err.contains(secret) && !err.contains(&TEST_KEY[..12]),
                "{err}"
            );
        }
    }
}

#[test]
fn the_uri_is_a_key_name() {
    let key = GcpKey::from_uri(&NAME.replace("example", "example.com:p"), None).unwrap();
    assert_eq!(
        key.key_url,
        "https://cloudkms.googleapis.com/v1/projects/example.com:p/locations/europe-west1/keyRings/tokenless/cryptoKeys/root"
    );
    assert_eq!(
        GcpKey::from_uri(NAME, None).unwrap().reference(),
        format!("gcp-kms://{NAME}")
    );
    for (name, says) in [
        ("projects/p".to_string(), "full resource name"),
        (format!("{NAME}/cryptoKeyVersions/1"), "without a version"),
        (NAME.replace("root", "a?b"), "'a?b' is not a valid name"),
        (NAME.replace("tokenless", ".."), "'..' is not a valid name"),
    ] {
        let err = GcpKey::from_uri(&name, None).err().unwrap();
        assert!(err.contains(says), "{name}: {err}");
    }
}
