// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::memory::MemoryStore;

fn store() -> Arc<MemoryStore> {
    Arc::new(MemoryStore::new())
}

#[tokio::test]
async fn secrets_round_trip_under_their_scope_key() {
    let store = store();
    let root = AesGcmCipher::generate_key();
    let envelope = Envelope::open(&root, store.clone()).await.unwrap();
    let vault = VaultId::new();

    let ct = envelope
        .encrypt(KeyScope::Vault(vault), b"vault-secret", b"aad")
        .await
        .unwrap();
    assert_eq!(ct[0], FORMAT_V2);
    assert!(!ct.windows(12).any(|w| w == b"vault-secret"));
    assert_eq!(
        envelope.decrypt(&ct, b"aad").await.unwrap().as_slice(),
        b"vault-secret"
    );
    assert!(envelope.decrypt(&ct, b"other").await.is_err());

    // Each vault and the instance get their own data key, stored wrapped.
    envelope
        .encrypt(KeyScope::Instance, b"x", b"")
        .await
        .unwrap();
    let names: Vec<String> = store
        .list_ciphertexts()
        .await
        .unwrap()
        .into_iter()
        .filter_map(|c| match c.owner {
            CiphertextOwner::KeyMaterial { name } => Some(name),
            _ => None,
        })
        .collect();
    assert!(names.contains(&INSTANCE_KEY.to_string()));
    assert!(names.contains(&data_key_name(KeyScope::Instance)));
    assert!(names.contains(&data_key_name(KeyScope::Vault(vault))));

    // Pointing a ciphertext at another vault's key does not decrypt it.
    let other = VaultId::new();
    envelope
        .encrypt(KeyScope::Vault(other), b"y", b"")
        .await
        .unwrap();
    let mut moved = ct.clone();
    moved[1..=SCOPE_LEN].copy_from_slice(other.0.as_bytes());
    assert!(envelope.decrypt(&moved, b"aad").await.is_err());
}

#[tokio::test]
async fn the_database_alone_needs_the_root_key() {
    let store = store();
    let root = AesGcmCipher::generate_key();
    let ct = Envelope::open(&root, store.clone())
        .await
        .unwrap()
        .encrypt(KeyScope::Instance, b"secret", b"")
        .await
        .unwrap();

    // Restarting with the same root key reads it.
    let again = Envelope::open(&root, store.clone()).await.unwrap();
    assert_eq!(again.decrypt(&ct, b"").await.unwrap().as_slice(), b"secret");

    // Another root key opens nothing, and says why.
    let err = Envelope::open(&AesGcmCipher::generate_key(), store.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("root key does not match"), "{err}");
}

#[tokio::test]
async fn rotating_the_root_key_rewraps_only_the_instance_key() {
    let store = store();
    let old_root = AesGcmCipher::generate_key();
    let new_root = AesGcmCipher::generate_key();
    let ct = Envelope::open(&old_root, store.clone())
        .await
        .unwrap()
        .encrypt(KeyScope::Vault(VaultId::new()), b"secret", b"")
        .await
        .unwrap();

    assert!(
        Envelope::rotate_root(store.as_ref(), &new_root, &old_root)
            .await
            .is_err(),
        "the current root key must be the right one"
    );
    Envelope::rotate_root(store.as_ref(), &old_root, &new_root)
        .await
        .unwrap();

    let rotated = Envelope::open(&new_root, store.clone()).await.unwrap();
    assert_eq!(
        rotated.decrypt(&ct, b"").await.unwrap().as_slice(),
        b"secret"
    );
    assert!(Envelope::open(&old_root, store.clone()).await.is_err());
}

#[tokio::test]
async fn rotating_before_the_first_start_says_so() {
    let err = Envelope::rotate_root(
        store().as_ref(),
        &AesGcmCipher::generate_key(),
        &AesGcmCipher::generate_key(),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(err.contains("start the server once first"), "{err}");
}

/// A KMS stand-in: a key it never hands out, a name, and a switch that
/// makes it refuse to decrypt (a credential allowed only to encrypt).
struct FakeKms {
    reference: String,
    key: AesGcmCipher,
    may_decrypt: bool,
    decrypts: std::sync::atomic::AtomicUsize,
}

impl FakeKms {
    fn new(reference: &str) -> Arc<Self> {
        Self::with(reference, true)
    }

    fn with(reference: &str, may_decrypt: bool) -> Arc<Self> {
        Arc::new(Self {
            reference: reference.into(),
            key: AesGcmCipher::new(&AesGcmCipher::generate_key()).unwrap(),
            may_decrypt,
            decrypts: Default::default(),
        })
    }
}

#[async_trait]
impl ExternalKey for FakeKms {
    fn reference(&self) -> &str {
        &self.reference
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        assert_eq!(context, EXTERNAL_CONTEXT);
        self.key.seal(plaintext, context.as_bytes())
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        if !self.may_decrypt {
            return Err(ControlError::crypto("fake.decrypt", "403 not allowed"));
        }
        self.decrypts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.key.open(ciphertext, context.as_bytes())
    }
}

fn external(kms: &Arc<FakeKms>) -> RootKey {
    RootKey::External(kms.clone())
}

#[tokio::test]
async fn an_external_key_wraps_the_instance_key_and_is_asked_once_per_open() {
    let store = store();
    let kms = FakeKms::new("fake://kms/one");
    let envelope = Envelope::open_with(&external(&kms), store.clone())
        .await
        .unwrap();
    let ct = envelope
        .encrypt(KeyScope::Vault(VaultId::new()), b"secret", b"")
        .await
        .unwrap();
    envelope
        .encrypt(KeyScope::Instance, b"x", b"")
        .await
        .unwrap();
    // The first start unwraps what it stored, proving decrypt works; data
    // keys never go to the KMS.
    assert_eq!(kms.decrypts.load(std::sync::atomic::Ordering::Relaxed), 1);

    let stored = store.get_key_material(INSTANCE_KEY).await.unwrap().unwrap();
    assert_eq!(stored[0], FORMAT_EXTERNAL);
    assert!(stored.windows(14).any(|w| w == b"fake://kms/one"));

    let again = Envelope::open_with(&external(&kms), store.clone())
        .await
        .unwrap();
    assert_eq!(again.decrypt(&ct, b"").await.unwrap().as_slice(), b"secret");
    assert_eq!(kms.decrypts.load(std::sync::atomic::Ordering::Relaxed), 2);
}

#[tokio::test]
async fn the_wrong_kind_of_root_key_names_the_one_needed() {
    // Data under a KMS key, opened with a local key or another KMS key.
    let store = store();
    let kms = FakeKms::new("fake://kms/one");
    Envelope::open_with(&external(&kms), store.clone())
        .await
        .unwrap();
    let err = Envelope::open(&AesGcmCipher::generate_key(), store.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("held by the external key fake://kms/one")
            && err.contains("--root-key-kms fake://kms/one"),
        "{err}"
    );
    let err = Envelope::open_with(&external(&FakeKms::new("fake://kms/two")), store.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("fake://kms/one, not fake://kms/two"), "{err}");

    // Data under a local key, opened with a KMS key.
    let local = store_with_local_root().await;
    let err = Envelope::open_with(&external(&kms), local.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("wrapped by a local root key") && err.contains("--to-kms fake://kms/one"),
        "{err}"
    );
}

async fn store_with_local_root() -> Arc<MemoryStore> {
    let store = store();
    Envelope::open(&AesGcmCipher::generate_key(), store.clone())
        .await
        .unwrap();
    store
}

#[tokio::test]
async fn the_root_key_moves_to_a_kms_and_back_without_touching_secrets() {
    let store = store();
    let local = AesGcmCipher::generate_key();
    let ct = Envelope::open(&local, store.clone())
        .await
        .unwrap()
        .encrypt(KeyScope::Vault(VaultId::new()), b"secret", b"")
        .await
        .unwrap();
    let before = store.list_ciphertexts().await.unwrap().len();

    let kms = FakeKms::new("fake://kms/one");
    let local_root = RootKey::Local(local.clone());
    Envelope::rotate(store.as_ref(), &local_root, &external(&kms))
        .await
        .unwrap();
    let opened = Envelope::open_with(&external(&kms), store.clone())
        .await
        .unwrap();
    assert_eq!(
        opened.decrypt(&ct, b"").await.unwrap().as_slice(),
        b"secret"
    );
    assert!(Envelope::open(&local, store.clone()).await.is_err());
    assert_eq!(store.list_ciphertexts().await.unwrap().len(), before);

    // Between two KMS keys, then back to a new local key.
    let other = FakeKms::new("fake://kms/two");
    Envelope::rotate(store.as_ref(), &external(&kms), &external(&other))
        .await
        .unwrap();
    let new_local = AesGcmCipher::generate_key();
    Envelope::rotate(
        store.as_ref(),
        &external(&other),
        &RootKey::Local(new_local.clone()),
    )
    .await
    .unwrap();
    let back = Envelope::open(&new_local, store.clone()).await.unwrap();
    assert_eq!(back.decrypt(&ct, b"").await.unwrap().as_slice(), b"secret");
}

#[tokio::test]
async fn a_kms_key_that_cannot_decrypt_is_refused_before_anything_changes() {
    let store = store();
    let local = AesGcmCipher::generate_key();
    Envelope::open(&local, store.clone()).await.unwrap();
    let before = store.get_key_material(INSTANCE_KEY).await.unwrap();

    let encrypt_only = FakeKms::with("fake://kms/encrypt-only", false);
    let err = Envelope::rotate(
        store.as_ref(),
        &RootKey::Local(local.clone()),
        &external(&encrypt_only),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(
        err.contains("could not unwrap it again, so the stored root key was not changed")
            && err.contains("403 not allowed"),
        "{err}"
    );
    assert_eq!(store.get_key_material(INSTANCE_KEY).await.unwrap(), before);
    Envelope::open(&local, store.clone()).await.unwrap();

    // A first start under it fails too, and leaves nothing behind: the
    // same data then starts under another key.
    let fresh = self::store();
    let err = Envelope::open_with(&external(&encrypt_only), fresh.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("403 not allowed"), "{err}");
    assert!(fresh
        .get_key_material(INSTANCE_KEY)
        .await
        .unwrap()
        .is_none());
    Envelope::open_with(&external(&FakeKms::new("fake://kms/other")), fresh)
        .await
        .unwrap();
}

/// A KMS that, while asked to wrap, lets another rotation finish first.
struct Overtaken {
    inner: Arc<FakeKms>,
    store: Arc<MemoryStore>,
    old: RootKey,
    winner: RootKey,
}

#[async_trait]
impl ExternalKey for Overtaken {
    fn reference(&self) -> &str {
        self.inner.reference()
    }

    async fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<Vec<u8>, ControlError> {
        Envelope::rotate(self.store.as_ref(), &self.old, &self.winner).await?;
        self.inner.encrypt(plaintext, context).await
    }

    async fn decrypt(
        &self,
        ciphertext: &[u8],
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ControlError> {
        self.inner.decrypt(ciphertext, context).await
    }
}

#[tokio::test]
async fn of_two_overlapping_rotations_one_wins_and_the_other_says_so() {
    let store = store();
    let old = AesGcmCipher::generate_key();
    Envelope::open(&old, store.clone()).await.unwrap();
    let winner = RootKey::Local(AesGcmCipher::generate_key());
    let loser = RootKey::External(Arc::new(Overtaken {
        inner: FakeKms::new("fake://kms/late"),
        store: store.clone(),
        old: RootKey::Local(old.clone()),
        winner: winner.clone(),
    }));
    let err = Envelope::rotate(store.as_ref(), &RootKey::Local(old), &loser)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("replaced by someone else"), "{err}");
    Envelope::open_with(&winner, store).await.unwrap();
}

#[test]
fn a_local_root_key_never_shows_in_debug() {
    let local = RootKey::Local(Zeroizing::new([7u8; 32]));
    assert_eq!(format!("{local:?}"), "Local(***)");
    assert_eq!(local.describe(), "a local root key");
    let kms = FakeKms::new("fake://kms/one");
    assert_eq!(
        format!("{:?}", external(&kms)),
        "External(\"fake://kms/one\")"
    );
}

#[test]
fn a_truncated_external_instance_key_is_reported() {
    for bad in [
        &[FORMAT_EXTERNAL][..],
        &[FORMAT_EXTERNAL, 0, 9, b'a'],
        &[FORMAT_EXTERNAL, 0, 1, b'a'],
    ] {
        let err = wrapped_by(bad).err().unwrap().to_string();
        assert!(err.contains("truncated"), "{err}");
    }
    assert!(wrapped_by(&[0x7f, 1, 2]).is_err());
}

/// Moving the root key re-wraps the instance key and keeps it, and the
/// data keys under it. The docs promise only what follows from that: the
/// old root key, with a copy of the database from before the move, still
/// opens the secrets of any later copy. Should rotation ever replace the
/// instance key, this test and the docs change together.
#[tokio::test]
async fn the_old_root_key_and_an_old_copy_still_open_later_secrets() {
    let store = store();
    let old_root = AesGcmCipher::generate_key();
    Envelope::open(&old_root, store.clone()).await.unwrap();
    // A backup taken before the move: the wrapped instance key.
    let old_instance_row = store.get_key_material(INSTANCE_KEY).await.unwrap().unwrap();

    let kms = FakeKms::new("fake://kms/one");
    Envelope::rotate(
        store.as_ref(),
        &RootKey::Local(old_root.clone()),
        &external(&kms),
    )
    .await
    .unwrap();
    let vault = VaultId::new();
    let added_later = Envelope::open_with(&external(&kms), store.clone())
        .await
        .unwrap()
        .encrypt(KeyScope::Vault(vault), b"added after the move", b"")
        .await
        .unwrap();

    // The old backup's instance key row, with a later copy's data key row,
    // opens under the old root key; the KMS is never asked.
    let copy = self::store();
    copy.put_key_material_if_absent(INSTANCE_KEY, old_instance_row)
        .await
        .unwrap();
    let name = data_key_name(KeyScope::Vault(vault));
    let data_key_row = store.get_key_material(&name).await.unwrap().unwrap();
    copy.put_key_material_if_absent(&name, data_key_row)
        .await
        .unwrap();
    let decrypts = kms.decrypts.load(std::sync::atomic::Ordering::Relaxed);
    let opened = Envelope::open(&old_root, copy).await.unwrap();
    assert_eq!(
        opened.decrypt(&added_later, b"").await.unwrap().as_slice(),
        b"added after the move"
    );
    assert_eq!(
        kms.decrypts.load(std::sync::atomic::Ordering::Relaxed),
        decrypts
    );
}
