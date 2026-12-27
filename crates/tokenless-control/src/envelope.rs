// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Envelope encryption under a root key the operator supplies.
//!
//! ```text
//! root key            supplied at start (a file or TOKENLESS_ROOT_KEY), never stored here
//!  └ instance key     random, stored in the database wrapped by the root key
//!     └ data keys     random, stored wrapped by the instance key:
//!        ├ instance   signing and CA keys, authenticator secrets, variables
//!        └ vault/<id> that vault's credentials
//! ```
//!
//! A copy of the database alone decrypts nothing. Replacing the root key
//! re-wraps the instance key and touches no secret.
//!
//! The root key is either a local key ([`RootKey::Local`]) or a key that
//! never leaves an external key manager ([`RootKey::External`], a KMS),
//! which is asked to unwrap the instance key once, when the server opens.
//! The stored instance key says which: `0x01 || nonce || ciphertext` under
//! a local key, `0x10 || len(reference) u16 BE || reference || ciphertext`
//! under an external one, so a server started with the wrong kind of key
//! says which one it needs.
//!
//! Ciphertext layout: `0x02 || scope(16) || inner`, where `scope` is the
//! vault ID (all zeros for the instance scope) and `inner` is the data
//! key's [`AesGcmCipher`] output.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokenless_core::audit::{AuditEvent, AuditOutcome};
use tokenless_core::ids::VaultId;
use tracing::info;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cipher::{AesGcmCipher, KeyScope, SecretCipher, FORMAT_V1};
use crate::error::ControlError;
use crate::store::{CiphertextOwner, NodeStore, StoredCiphertext};

const FORMAT_V2: u8 = 2;
/// The instance key, wrapped by an external key manager.
const FORMAT_EXTERNAL: u8 = 0x10;
const SCOPE_LEN: usize = 16;
/// Key material names under this prefix belong to the hierarchy itself.
const PREFIX: &str = "envelope/";
const INSTANCE_KEY: &str = "envelope/instance-key";

fn data_key_name(scope: KeyScope) -> String {
    match scope {
        KeyScope::Instance => format!("{PREFIX}data-key/instance"),
        KeyScope::Vault(id) => format!("{PREFIX}data-key/vault/{id}"),
    }
}

fn scope_bytes(scope: KeyScope) -> [u8; SCOPE_LEN] {
    match scope {
        KeyScope::Instance => [0; SCOPE_LEN],
        KeyScope::Vault(id) => *id.0.as_bytes(),
    }
}

fn scope_from_bytes(bytes: &[u8]) -> Result<KeyScope, ControlError> {
    let uuid = Uuid::from_slice(bytes)
        .map_err(|e| ControlError::crypto("envelope.decrypt", format!("bad scope: {e}")))?;
    Ok(if uuid.is_nil() {
        KeyScope::Instance
    } else {
        KeyScope::Vault(VaultId(uuid))
    })
}

fn to_key(name: &str, bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, ControlError> {
    let key: [u8; 32] = bytes.try_into().map_err(|_| {
        ControlError::crypto("envelope.key", format!("key '{name}' is not 32 bytes"))
    })?;
    Ok(Zeroizing::new(key))
}

/// The context an external key manager binds the wrapped instance key to.
const EXTERNAL_CONTEXT: &str = "tokenless:envelope/instance-key";

/// A key held by an external key manager (a KMS), which encrypts and
/// decrypts small values with it and never hands it out.
#[async_trait]
pub trait ExternalKey: Send + Sync {
    /// Names the key, stable across restarts, such as
    /// `ovh-okms://eu-west-rbx.okms.ovh.net/<okms id>/<key id>`. It is
    /// stored with the instance key it wraps; it is not a secret.
    fn reference(&self) -> &str;
    /// Encrypts `plaintext`, bound to `context`.
    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError>;
    /// Decrypts what [`ExternalKey::encrypt`] returned for the same `context`.
    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError>;
}

/// What wraps the instance key.
#[derive(Clone)]
pub enum RootKey {
    /// 32 bytes the operator keeps in a file or an environment variable.
    Local(Zeroizing<[u8; 32]>),
    /// A key in an external key manager.
    External(Arc<dyn ExternalKey>),
}

impl RootKey {
    /// Says which key this is, without revealing a local key.
    pub fn describe(&self) -> String {
        match self {
            RootKey::Local(_) => "a local root key".into(),
            RootKey::External(key) => key.reference().into(),
        }
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RootKey::Local(_) => f.write_str("Local(***)"),
            RootKey::External(key) => f.debug_tuple("External").field(&key.reference()).finish(),
        }
    }
}

/// What the stored instance key says wrapped it.
enum WrappedBy<'a> {
    Local,
    External {
        reference: &'a str,
        ciphertext: &'a [u8],
    },
}

fn wrapped_by(wrapped: &[u8]) -> Result<WrappedBy<'_>, ControlError> {
    match wrapped.first() {
        Some(&FORMAT_V1) => Ok(WrappedBy::Local),
        Some(&FORMAT_EXTERNAL) => {
            let bad = || {
                ControlError::crypto(
                    "envelope.open",
                    "the stored instance key is truncated (external key format)",
                )
            };
            let len = wrapped.get(1..3).ok_or_else(bad)?;
            let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
            let reference = wrapped.get(3..3 + len).ok_or_else(bad)?;
            let reference = std::str::from_utf8(reference).map_err(|_| bad())?;
            let ciphertext = &wrapped[3 + len..];
            if ciphertext.is_empty() {
                return Err(bad());
            }
            Ok(WrappedBy::External {
                reference,
                ciphertext,
            })
        }
        _ => Err(ControlError::crypto(
            "envelope.open",
            "the stored instance key has an unknown format",
        )),
    }
}

/// [`wrap_instance`], then unwraps the result and compares: a KMS
/// credential that may encrypt but not decrypt must not leave an instance
/// key nobody can open. Nothing is stored here.
async fn wrap_checked(
    root: &RootKey,
    instance: &[u8],
    operation: &str,
) -> Result<Vec<u8>, ControlError> {
    let wrapped = wrap_instance(root, instance).await?;
    let check = unwrap_instance(
        root,
        &wrapped,
        operation,
        "the new root key could not unwrap what it wrapped",
    )
    .await
    .map_err(|e| {
        ControlError::crypto(
            operation,
            format!(
                "{} wrapped the instance key but could not unwrap it again, so the stored root key was not changed: {e}. A KMS credential needs permission to decrypt as well as encrypt",
                root.describe()
            ),
        )
    })?;
    if check.as_slice() != instance {
        return Err(ControlError::crypto(
            operation,
            format!(
                "{} returned a different instance key than it was given, so the stored root key was not changed",
                root.describe()
            ),
        ));
    }
    Ok(wrapped)
}

async fn wrap_instance(root: &RootKey, instance: &[u8]) -> Result<Vec<u8>, ControlError> {
    match root {
        RootKey::Local(key) => AesGcmCipher::new(key)?.seal(instance, INSTANCE_KEY.as_bytes()),
        RootKey::External(key) => {
            let reference = key.reference().as_bytes();
            let len = u16::try_from(reference.len()).map_err(|_| {
                ControlError::crypto(
                    "envelope.wrap",
                    format!(
                        "the external key reference is {} bytes long",
                        reference.len()
                    ),
                )
            })?;
            let ciphertext = key.encrypt(instance, EXTERNAL_CONTEXT).await?;
            let mut out = Vec::with_capacity(3 + reference.len() + ciphertext.len());
            out.push(FORMAT_EXTERNAL);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(reference);
            out.extend_from_slice(&ciphertext);
            Ok(out)
        }
    }
}

/// Unwraps the stored instance key with `root`, or says which root key it
/// needs instead. `mismatch` explains a local key that does not open it.
async fn unwrap_instance(
    root: &RootKey,
    wrapped: &[u8],
    operation: &str,
    mismatch: &str,
) -> Result<Zeroizing<Vec<u8>>, ControlError> {
    match (wrapped_by(wrapped)?, root) {
        (WrappedBy::Local, RootKey::Local(key)) => AesGcmCipher::new(key)?
            .open(wrapped, INSTANCE_KEY.as_bytes())
            .map_err(|_| ControlError::crypto(operation, mismatch)),
        (WrappedBy::Local, RootKey::External(key)) => Err(ControlError::crypto(
            operation,
            format!(
                "this data's instance key is wrapped by a local root key, not by {}; move it there first with `tokenless admin rotate-root-key --to-kms {}`, given the current root key",
                key.reference(),
                key.reference()
            ),
        )),
        (WrappedBy::External { reference, .. }, RootKey::Local(_)) => Err(ControlError::crypto(
            operation,
            format!("this data's instance key is held by the external key {reference}; start with --root-key-kms {reference}"),
        )),
        (
            WrappedBy::External {
                reference,
                ciphertext,
            },
            RootKey::External(key),
        ) => {
            if reference != key.reference() {
                return Err(ControlError::crypto(
                    operation,
                    format!(
                        "this data's instance key is held by the external key {reference}, not {}; start with --root-key-kms {reference}",
                        key.reference()
                    ),
                ));
            }
            key.decrypt(ciphertext, EXTERNAL_CONTEXT).await
        }
    }
}

/// What a stored value was encrypted with before the hierarchy existed,
/// and the associated data it was bound to.
fn legacy_binding(owner: &CiphertextOwner) -> Option<(KeyScope, Vec<u8>)> {
    match owner {
        CiphertextOwner::Credential { id, vault_id } => Some((
            KeyScope::Vault(*vault_id),
            crate::service::policy::credential_aad(id, vault_id),
        )),
        CiphertextOwner::Variable { id } => {
            Some((KeyScope::Instance, crate::service::render::variable_aad(id)))
        }
        CiphertextOwner::UserTotp { id } => {
            Some((KeyScope::Instance, crate::service::auth::totp_aad(id)))
        }
        CiphertextOwner::KeyMaterial { name } if !name.starts_with(PREFIX) => {
            Some((KeyScope::Instance, crate::keys::aad(name)))
        }
        // Written only under the hierarchy, never by an older version.
        CiphertextOwner::KeyMaterial { .. }
        | CiphertextOwner::OidcClientSecret { .. }
        | CiphertextOwner::AuditDestinationSecret { .. }
        | CiphertextOwner::AuditDestinationHeader { .. } => None,
    }
}

/// The key hierarchy, opened with the root key.
pub struct Envelope {
    store: Arc<dyn NodeStore>,
    instance_key: AesGcmCipher,
    data_keys: Mutex<HashMap<KeyScope, Arc<AesGcmCipher>>>,
}

impl Envelope {
    /// Opens the hierarchy, creating it on first start. Secrets stored by a
    /// version without it (encrypted directly under what is now the root
    /// key) are re-encrypted under their data keys in one transaction.
    pub async fn open(
        root_key: &[u8; 32],
        store: Arc<dyn NodeStore>,
    ) -> Result<Self, ControlError> {
        Self::open_with(&RootKey::Local(Zeroizing::new(*root_key)), store).await
    }

    /// [`Envelope::open`] under any [`RootKey`]. An external key is asked
    /// to unwrap the instance key once here, and never again.
    pub async fn open_with(
        root: &RootKey,
        store: Arc<dyn NodeStore>,
    ) -> Result<Self, ControlError> {
        let stored = store.list_ciphertexts().await?;
        let legacy: Vec<StoredCiphertext> = stored
            .into_iter()
            .filter(|c| {
                c.ciphertext.first() == Some(&FORMAT_V1) && legacy_binding(&c.owner).is_some()
            })
            .collect();
        // Secrets from before the hierarchy were encrypted directly under
        // a local root key; only that key can move them.
        let local_root = match root {
            RootKey::Local(key) => Some(AesGcmCipher::new(key)?),
            RootKey::External(key) if !legacy.is_empty() => {
                return Err(ControlError::crypto(
                    "envelope.open",
                    format!(
                        "{} secrets predate the key hierarchy and are encrypted under the local root key; start once with that key (--root-key-file) to move them, then move the root key to {}",
                        legacy.len(),
                        key.reference()
                    ),
                ))
            }
            RootKey::External(_) => None,
        };
        // Check the root key opens the existing secrets before writing
        // anything under it: a mistyped key must not become the root.
        if let (Some(first), Some(root)) = (legacy.first(), &local_root) {
            if let Some((_, aad)) = legacy_binding(&first.owner) {
                root.open(&first.ciphertext, &aad).map_err(|_| {
                    ControlError::crypto(
                        "envelope.open",
                        "this root key does not decrypt the existing secrets; start with the master.key this data was created with",
                    )
                })?;
            }
        }
        const MISMATCH: &str = "the root key does not match the one this data is encrypted with; start with the original root key (--root-key-file or TOKENLESS_ROOT_KEY)";
        let instance = match store.get_key_material(INSTANCE_KEY).await? {
            Some(wrapped) => unwrap_instance(root, &wrapped, "envelope.open", MISMATCH).await?,
            None => {
                let fresh = AesGcmCipher::generate_key();
                let wrapped = wrap_checked(root, fresh.as_ref(), "envelope.open").await?;
                let stored = store
                    .put_key_material_if_absent(INSTANCE_KEY, wrapped.clone())
                    .await?;
                if stored == wrapped {
                    info!(root = %root.describe(), "created the instance key");
                    Zeroizing::new(fresh.to_vec())
                } else {
                    // Another server stored its instance key first.
                    unwrap_instance(root, &stored, "envelope.open", MISMATCH).await?
                }
            }
        };
        let envelope = Self {
            store,
            instance_key: AesGcmCipher::new(&*to_key(INSTANCE_KEY, &instance)?)?,
            data_keys: Mutex::new(HashMap::new()),
        };
        if let Some(root) = &local_root {
            envelope.migrate(root, legacy).await?;
        }
        Ok(envelope)
    }

    /// Whether the store holds no secret yet, so a new root key may be
    /// created for it.
    pub async fn is_empty(store: &dyn NodeStore) -> Result<bool, ControlError> {
        Ok(store.list_ciphertexts().await?.is_empty())
    }

    async fn migrate(
        &self,
        root: &AesGcmCipher,
        legacy: Vec<StoredCiphertext>,
    ) -> Result<(), ControlError> {
        if legacy.is_empty() {
            return Ok(());
        }
        let mut changes = Vec::with_capacity(legacy.len());
        for old in legacy {
            let Some((scope, aad)) = legacy_binding(&old.owner) else {
                continue;
            };
            let plaintext = root.open(&old.ciphertext, &aad).map_err(|e| {
                ControlError::crypto(
                    "envelope.migrate",
                    format!("{:?} could not be decrypted: {e}", old.owner),
                )
            })?;
            let new = self.encrypt(scope, &plaintext, &aad).await?;
            changes.push((old, new));
        }
        let event = AuditEvent::new("system", "keys.migrate", AuditOutcome::Success)
            .detail("count", changes.len().to_string());
        let replaced = self.store.replace_ciphertexts(&changes, &[event]).await?;
        info!(
            count = replaced,
            "re-encrypted stored secrets under the key hierarchy"
        );
        Ok(())
    }

    /// Re-wraps the instance key under `new_root`. No secret is touched.
    pub async fn rotate_root(
        store: &dyn NodeStore,
        old_root: &[u8; 32],
        new_root: &[u8; 32],
    ) -> Result<(), ControlError> {
        Self::rotate(
            store,
            &RootKey::Local(Zeroizing::new(*old_root)),
            &RootKey::Local(Zeroizing::new(*new_root)),
        )
        .await
    }

    /// [`Envelope::rotate_root`] between any two [`RootKey`]s: a local key
    /// to a KMS key, back, or between two KMS keys. The new key must unwrap
    /// what it wrapped before anything is written, so a KMS credential that
    /// may encrypt but not decrypt cannot leave data nobody can open.
    pub async fn rotate(
        store: &dyn NodeStore,
        old_root: &RootKey,
        new_root: &RootKey,
    ) -> Result<(), ControlError> {
        let wrapped = store.get_key_material(INSTANCE_KEY).await?.ok_or_else(|| {
            ControlError::crypto(
                "envelope.rotate",
                "there is no instance key yet; start the server once first",
            )
        })?;
        let instance = unwrap_instance(
            old_root,
            &wrapped,
            "envelope.rotate",
            "the current root key does not match the one this data is encrypted with",
        )
        .await?;
        let rewrapped = wrap_checked(new_root, &instance, "envelope.rotate").await?;
        let event = AuditEvent::new("system", "keys.rotate_root", AuditOutcome::Success)
            .detail("from", old_root.describe())
            .detail("to", new_root.describe());
        store
            .replace_key_material(INSTANCE_KEY, &wrapped, rewrapped, &[event])
            .await?;
        info!(from = %old_root.describe(), to = %new_root.describe(), "root key replaced");
        Ok(())
    }

    fn cached(&self, scope: KeyScope) -> Result<Option<Arc<AesGcmCipher>>, ControlError> {
        Ok(self
            .data_keys
            .lock()
            .map_err(|_| ControlError::crypto("envelope.cache", "data key cache lock poisoned"))?
            .get(&scope)
            .cloned())
    }

    fn unwrap_data_key(
        &self,
        scope: KeyScope,
        wrapped: &[u8],
    ) -> Result<Arc<AesGcmCipher>, ControlError> {
        let name = data_key_name(scope);
        let key = self
            .instance_key
            .open(wrapped, name.as_bytes())
            .map_err(|e| ControlError::crypto("envelope.key", format!("data key '{name}': {e}")))?;
        let cipher = Arc::new(AesGcmCipher::new(&*to_key(&name, &key)?)?);
        self.data_keys
            .lock()
            .map_err(|_| ControlError::crypto("envelope.cache", "data key cache lock poisoned"))?
            .insert(scope, cipher.clone());
        Ok(cipher)
    }

    /// The scope's data key, created on first use when `create`.
    async fn data_key(
        &self,
        scope: KeyScope,
        create: bool,
    ) -> Result<Arc<AesGcmCipher>, ControlError> {
        if let Some(cipher) = self.cached(scope)? {
            return Ok(cipher);
        }
        let name = data_key_name(scope);
        let wrapped = match self.store.get_key_material(&name).await? {
            Some(wrapped) => wrapped,
            None if create => {
                let fresh = AesGcmCipher::generate_key();
                let wrapped = self.instance_key.seal(fresh.as_ref(), name.as_bytes())?;
                // Two first uses at once both insert; the first one stored wins.
                self.store
                    .put_key_material_if_absent(&name, wrapped)
                    .await?
            }
            None => {
                return Err(ControlError::crypto(
                    "envelope.decrypt",
                    format!("there is no data key '{name}' for this secret"),
                ))
            }
        };
        self.unwrap_data_key(scope, &wrapped)
    }
}

#[async_trait]
impl SecretCipher for Envelope {
    async fn encrypt(
        &self,
        scope: KeyScope,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, ControlError> {
        let inner = self.data_key(scope, true).await?.seal(plaintext, aad)?;
        let mut out = Vec::with_capacity(1 + SCOPE_LEN + inner.len());
        out.push(FORMAT_V2);
        out.extend_from_slice(&scope_bytes(scope));
        out.extend_from_slice(&inner);
        Ok(out)
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        if ciphertext.len() < 1 + SCOPE_LEN || ciphertext[0] != FORMAT_V2 {
            return Err(ControlError::crypto(
                "envelope.decrypt",
                "ciphertext is truncated or has an unknown format",
            ));
        }
        let scope = scope_from_bytes(&ciphertext[1..=SCOPE_LEN])?;
        self.data_key(scope, false)
            .await?
            .open(&ciphertext[1 + SCOPE_LEN..], aad)
    }
}

#[cfg(test)]
mod tests;
