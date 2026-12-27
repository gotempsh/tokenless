// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::HashMap;

use chrono::TimeZone;

use super::super::testing::{body_json, round_trip, serve, text, Seen};
use super::*;

const ARN: &str = "arn:aws:kms:eu-west-1:111122223333:key/5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b";

fn credentials(session: Option<&str>) -> Credentials {
    Credentials {
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
        session_token: session.map(|s| Zeroizing::new(s.into())),
    }
}

fn key(origin: &str, source: Source) -> AwsKey {
    AwsKey::new(origin, ARN, "eu-west-1", source).unwrap()
}

fn header<'a>(headers: &'a [(&'static str, String)], name: &str) -> &'a str {
    &headers.iter().find(|(n, _)| *n == name).unwrap().1
}

/// A KMS that binds the ciphertext to the encryption context.
fn kms(r: &Seen) -> (u16, String) {
    let body = body_json(r);
    let context = body["EncryptionContext"].to_string();
    if r.header("x-amz-target") == Some("TrentService.Encrypt") {
        let blob = STANDARD.encode(format!("{context}|{}", text(&body["Plaintext"])));
        (
            200,
            json!({"KeyId": ARN, "CiphertextBlob": blob}).to_string(),
        )
    } else {
        let blob = STANDARD.decode(text(&body["CiphertextBlob"])).unwrap();
        match String::from_utf8(blob)
            .unwrap()
            .strip_prefix(&format!("{context}|"))
        {
            Some(p) => (200, json!({"KeyId": ARN, "Plaintext": p}).to_string()),
            None => (400, r#"{"__type":"InvalidCiphertextException"}"#.into()),
        }
    }
}

/// The `post-vanilla` case of AWS's Signature Version 4 test suite.
#[test]
fn a_signature_matches_the_published_one() {
    let headers = sign(
        &credentials(None),
        "us-east-1",
        "service",
        Utc.with_ymd_and_hms(2015, 8, 30, 12, 36, 0).unwrap(),
        &[("host", "example.amazonaws.com")],
        b"",
    );
    assert_eq!(
        header(&headers, "authorization"),
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
         SignedHeaders=host;x-amz-date, \
         Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
    );
}

/// A KMS request with a session token, signed the same by botocore 1.45.
#[test]
fn a_kms_request_is_signed_as_aws_own_client_signs_it() {
    let headers = sign(
        &credentials(Some("session-token")),
        "eu-west-1",
        "kms",
        Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
        &[
            ("content-type", CONTENT_TYPE),
            ("host", "kms.eu-west-1.amazonaws.com"),
            ("x-amz-target", "TrentService.Encrypt"),
        ],
        br#"{"KeyId":"k","Plaintext":"AA=="}"#,
    );
    assert_eq!(header(&headers, "x-amz-security-token"), "session-token");
    assert_eq!(
        header(&headers, "authorization"),
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260102/eu-west-1/kms/aws4_request, \
         SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, \
         Signature=b0895edfce902c486b093dda5d8d81764ef5bf960704a4991edc44a6e21ff1cc"
    );
}

#[tokio::test]
async fn encrypt_and_decrypt_follow_the_api() {
    let (origin, seen) = serve(|r, _| kms(r)).await;
    round_trip(&key(&origin, Source::Static(credentials(None)))).await;
    let seen = seen.lock().unwrap();
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("POST", "/")
    );
    assert_eq!(seen[0].header("content-type"), Some(CONTENT_TYPE));
    // The host that is signed is the host that is asked.
    assert_eq!(seen[0].header("host"), origin.strip_prefix("http://"));
    assert!(seen[0]
        .header("authorization")
        .unwrap()
        .contains("SignedHeaders=content-type;host;x-amz-date;x-amz-target,"));
    let body = body_json(&seen[0]);
    assert_eq!(body["KeyId"], ARN);
    assert_eq!(body["EncryptionContext"], json!({"tokenless": "ctx"}));
}

#[tokio::test]
async fn throttling_is_retried_and_a_refusal_is_explained() {
    let (origin, seen) = serve(|r, n| match n {
        0 => (400, r#"{"__type":"ThrottlingException","message":"slow down"}"#.into()),
        1 => kms(r),
        _ => (
            400,
            r#"{"__type":"com.amazonaws.kms#AccessDeniedException","Message":"no identity-based policy allows it"}"#.into(),
        ),
    })
    .await;
    let key = key(&origin, Source::Static(credentials(Some("session-token"))));
    key.encrypt(b"k", "ctx").await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2);

    let err = key.decrypt(b"c", "ctx").await.unwrap_err().to_string();
    assert_eq!(seen.lock().unwrap().len(), 3, "a refusal is final");
    assert!(
        err.contains("AccessDeniedException: no identity-based policy allows it")
            && err.contains("kms:Decrypt")
            && err.contains(ARN),
        "{err}"
    );
    assert!(
        !err.contains("wJalr") && !err.contains("session-token"),
        "{err}"
    );
}

#[tokio::test]
async fn an_answer_from_another_key_is_refused() {
    let (origin, _) = serve(|_, _| {
        let answer =
            json!({"KeyId": "arn:aws:kms:eu-west-1:111122223333:key/other", "Plaintext": "AA=="});
        (200, answer.to_string())
    })
    .await;
    let err = key(&origin, Source::Static(credentials(None)))
        .decrypt(b"c", "ctx")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("key/other answered instead"), "{err}");
}

/// What signed the last request the KMS saw.
fn signer(seen: &[Seen]) -> (String, Option<String>) {
    let last = seen.last().unwrap();
    let auth = last.header("authorization").unwrap();
    let id = auth.split_once("Credential=").unwrap().1;
    (
        id.split_once('/').unwrap().0.to_string(),
        last.header("x-amz-security-token").map(str::to_string),
    )
}

#[tokio::test]
async fn an_instance_role_signs_through_a_session_token() {
    let role = json!({"Code": "Success", "AccessKeyId": "ASIAROLE", "SecretAccessKey": "s", "Token": "role-token"}).to_string();
    let (origin, seen) = serve(move |r, _| match (r.method.as_str(), r.path.as_str()) {
        ("PUT", "/latest/api/token") => (200, "imds-token".into()),
        ("GET", path) if r.header("x-aws-ec2-metadata-token") == Some("imds-token") => {
            match path.strip_prefix("/latest/meta-data/iam/security-credentials/") {
                Some("") => (200, "tokenless-role\n".into()),
                Some("tokenless-role") => (200, role.clone()),
                _ => (404, String::new()),
            }
        }
        ("POST", "/") => kms(r),
        _ => (401, String::new()),
    })
    .await;
    let source = Source::Instance {
        origin: origin.clone(),
    };
    key(&origin, source).encrypt(b"k", "ctx").await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(
        signer(&seen),
        ("ASIAROLE".into(), Some("role-token".into()))
    );
}

#[tokio::test]
async fn a_container_role_is_read_with_the_token_on_disk() {
    let role = json!({"AccessKeyId": "ASIATASK", "SecretAccessKey": "s", "Token": "task-token"})
        .to_string();
    let (origin, seen) = serve(move |r, _| match r.path.as_str() {
        "/creds" if r.header("authorization") == Some("pod-token") => (200, role.clone()),
        "/" => kms(r),
        _ => (403, String::new()),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "pod-token\n").unwrap();
    let source = Source::Container {
        url: format!("{origin}/creds"),
        token: None,
        token_file: Some(file),
    };
    key(&origin, source).encrypt(b"k", "ctx").await.unwrap();
    let seen = seen.lock().unwrap();
    assert_eq!(
        signer(&seen),
        ("ASIATASK".into(), Some("task-token".into()))
    );
}

#[tokio::test]
async fn a_web_identity_is_traded_at_sts() {
    let (origin, seen) = serve(|r, n| match n {
        0 => (
            200,
            "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
             <AccessKeyId>ASIAWEB</AccessKeyId><SecretAccessKey>s/+=</SecretAccessKey>\
             <SessionToken>web-token</SessionToken></Credentials>\
             </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
                .into(),
        ),
        1 => kms(r),
        _ => (
            403,
            "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized</Message></Error></ErrorResponse>".into(),
        ),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "jwt.a+b\n").unwrap();
    let key = key(
        &origin,
        Source::WebIdentity {
            sts: origin.clone(),
            token_file: file,
            role_arn: "arn:aws:iam::111122223333:role/tokenless".into(),
        },
    );
    key.encrypt(b"k", "ctx").await.unwrap();
    {
        let seen = seen.lock().unwrap();
        let form: HashMap<String, String> = url::form_urlencoded::parse(&seen[0].body)
            .into_owned()
            .collect();
        assert_eq!(form["Action"], "AssumeRoleWithWebIdentity");
        assert_eq!(form["RoleArn"], "arn:aws:iam::111122223333:role/tokenless");
        assert_eq!(form["WebIdentityToken"], "jwt.a+b");
        assert_eq!(signer(&seen), ("ASIAWEB".into(), Some("web-token".into())));
    }
    let err = key.encrypt(b"k", "ctx").await.unwrap_err().to_string();
    assert!(
        err.contains("AWS STS answered 403") && err.contains("AccessDenied: Not authorized"),
        "{err}"
    );
}

/// STS reports a brief failure to reach the identity provider as a 400.
#[tokio::test]
async fn sts_is_asked_again_when_it_could_not_reach_the_identity_provider() {
    let (origin, seen) = serve(|r, n| match n {
        0 => (
            400,
            "<ErrorResponse><Error><Code>IDPCommunicationError</Code></Error></ErrorResponse>"
                .into(),
        ),
        1 => (
            200,
            "<Credentials><AccessKeyId>ASIAWEB</AccessKeyId><SecretAccessKey>s</SecretAccessKey>\
             <SessionToken>t</SessionToken></Credentials>"
                .into(),
        ),
        2 => kms(r),
        _ => (
            400,
            "<ErrorResponse><Error><Code>InvalidIdentityToken</Code></Error></ErrorResponse>"
                .into(),
        ),
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, "jwt").unwrap();
    let key = key(
        &origin,
        Source::WebIdentity {
            sts: origin.clone(),
            token_file: file,
            role_arn: "arn:aws:iam::111122223333:role/tokenless".into(),
        },
    );
    key.encrypt(b"k", "ctx").await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 3);
    let err = key.encrypt(b"k", "ctx").await.unwrap_err().to_string();
    assert!(err.contains("InvalidIdentityToken"), "{err}");
    assert_eq!(seen.lock().unwrap().len(), 4, "a refusal is final");
}

fn find(vars: &[(&str, &str)]) -> Result<Source, String> {
    let vars: HashMap<String, String> = vars
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Source::find(None, &|name| vars.get(name).cloned(), "https://sts")
}

#[test]
fn the_environment_names_the_credential_in_aws_own_order() {
    let web = [("AWS_WEB_IDENTITY_TOKEN_FILE", "/t"), ("AWS_ROLE_ARN", "r")];
    let container = [("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/v2/x")];
    let keys = [("AWS_ACCESS_KEY_ID", "id"), ("AWS_SECRET_ACCESS_KEY", "s")];
    let all = [&keys[..], &web, &container].concat();
    assert!(matches!(find(&all).unwrap(), Source::Static(_)));
    let without_keys = [&web[..], &container].concat();
    assert!(matches!(
        find(&without_keys).unwrap(),
        Source::WebIdentity { .. }
    ));
    match find(&container).unwrap() {
        Source::Container { url, .. } => assert_eq!(url, "http://169.254.170.2/v2/x"),
        _ => panic!("expected the container's role"),
    }
    assert!(matches!(find(&[]).unwrap(), Source::Instance { .. }));
    assert!(find(&keys[..1]).err().unwrap().contains("without"));
}

#[test]
fn a_container_endpoint_is_local_or_https() {
    let full = "AWS_CONTAINER_CREDENTIALS_FULL_URI";
    for ok in [
        "http://169.254.170.23/v1/credentials",
        "http://[fd00:ec2::23]/v1/credentials",
        "http://localhost:8080/",
        "https://creds.example.com/",
    ] {
        assert!(find(&[(full, ok)]).is_ok(), "{ok}");
    }
    for bad in [
        "http://creds.example.com/",
        "http://169.254.170.2.example.com/",
        "nope",
    ] {
        assert!(find(&[(full, bad)]).is_err(), "{bad}");
    }
    // Never glued onto the address as a longer host name.
    assert!(find(&[("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", ".example.com/")]).is_err());
}

#[test]
fn a_credentials_file_gives_its_default_or_only_profile() {
    let both = "# comment\n[other]\naws_access_key_id = B\naws_secret_access_key = b\n\n\
                [default]\naws_access_key_id=A\naws_secret_access_key = a=/+\naws_session_token = t\n";
    let c = credentials_file(both).unwrap();
    assert_eq!(c.access_key_id, "A");
    assert_eq!(c.secret_access_key.as_str(), "a=/+");
    assert_eq!(c.session_token.unwrap().as_str(), "t");

    let one = "[kms]\naws_access_key_id = C\naws_secret_access_key = c\n";
    assert_eq!(credentials_file(one).unwrap().access_key_id, "C");
    for (text, says) in [
        ("[a]\n[b]\n", "no [default] profile"),
        ("aws_access_key_id = x\n", "no [default] profile"),
        (
            "[default]\naws_access_key_id = x\n",
            "needs aws_access_key_id and",
        ),
    ] {
        assert!(
            credentials_file(text).err().unwrap().contains(says),
            "{text}"
        );
    }
}

#[test]
fn the_uri_is_a_key_arn() {
    let parse = |arn: &str| AwsKey::from_uri(arn, None, &|_| None);
    for (arn, origin) in [
        (ARN.to_string(), "https://kms.eu-west-1.amazonaws.com"),
        (
            ARN.replace("arn:aws:kms:eu-west-1", "arn:aws-cn:kms:cn-north-1"),
            "https://kms.cn-north-1.amazonaws.com.cn",
        ),
        (
            ARN.replace("arn:aws:kms:eu-west-1", "arn:aws-eusc:kms:eusc-de-east-1"),
            "https://kms.eusc-de-east-1.amazonaws.eu",
        ),
        // Multi-Region keys.
        (
            ARN.replace(
                "key/5b0c1f4e-8d6a-4c55-b1a2-3c4d5e6f7a8b",
                "key/mrk-1234abcd",
            ),
            "https://kms.eu-west-1.amazonaws.com",
        ),
    ] {
        let key = parse(&arn).unwrap();
        assert_eq!(key.origin, origin);
        assert_eq!(key.reference(), format!("aws-kms://{arn}"));
    }
    for (arn, says) in [
        ("5b0c1f4e".to_string(), "needs the key's ARN"),
        (ARN.replace(":aws:", ":aws-iso:"), "not supported"),
        (ARN.replace("eu-west-1", "x.evil/"), "no valid region"),
        (ARN.replace("111122223333", "1"), "12-digit account"),
        (
            "arn:aws:kms:eu-west-1:111122223333:alias/a".into(),
            "alias can be pointed at another key",
        ),
        (ARN.replace(":key/", ":grant/"), "does not name a key"),
    ] {
        let err = parse(&arn).err().unwrap();
        assert!(err.contains(says), "{arn}: {err}");
    }
}
