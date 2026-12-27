// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A stand-in for a KMS and the services around it: it records each
//! request and answers with what the test's handler returns.

use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use serde_json::Value;
use tokenless_control::envelope::ExternalKey;

pub struct Seen {
    pub method: String,
    /// With its query.
    pub path: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }
}

/// Serves `handler`, called with each request and how many came before it.
/// Returns the origin and every request seen.
pub async fn serve<F>(handler: F) -> (String, Arc<Mutex<Vec<Seen>>>)
where
    F: Fn(&Seen, usize) -> (u16, String) + Clone + Send + Sync + 'static,
{
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let log = seen.clone();
    let app = Router::new().fallback(move |request: Request<Body>| {
        let (handler, log) = (handler.clone(), log.clone());
        async move {
            let (parts, body) = request.into_parts();
            let entry = Seen {
                method: parts.method.to_string(),
                path: parts.uri.to_string(),
                headers: parts.headers,
                body: to_bytes(body, usize::MAX).await.unwrap().to_vec(),
            };
            let mut log = log.lock().unwrap();
            let (status, answer) = handler(&entry, log.len());
            log.push(entry);
            (StatusCode::from_u16(status).unwrap(), answer)
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (origin, seen)
}

pub fn body_json(seen: &Seen) -> Value {
    serde_json::from_slice(&seen.body).unwrap()
}

pub fn text(value: &Value) -> String {
    value.as_str().unwrap().to_string()
}

/// What the envelope relies on: bytes come back as they went in, and only
/// under the context they were encrypted for.
pub async fn round_trip(key: &dyn ExternalKey) {
    let secret = b"\x00\xffthirty-two bytes of instance k";
    let ciphertext = key.encrypt(secret, "ctx").await.unwrap();
    let back = key.decrypt(&ciphertext, "ctx").await.unwrap();
    assert_eq!(back.as_slice(), secret);
    assert!(key.decrypt(&ciphertext, "other").await.is_err());
}
