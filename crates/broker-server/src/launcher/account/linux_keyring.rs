// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Publish new logins under the native key description for compatibility.
//! Older clients can change a key in place, so conditional cleanup records
//! the revoked credential's fingerprint separately from the mutable key.

use super::{decode, keychain_outcome, Keychain, LauncherError, KEYCHAIN_SERVICE};
use chrono::{DateTime, Utc};
use keyring::keyutils::{decode_error, KeyutilsCredential};
use linux_keyutils::{Key, KeyRing, KeyRingIdentifier};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn ttl(expires_at: DateTime<Utc>) -> usize {
    let seconds = expires_at
        .signed_duration_since(Utc::now())
        .num_seconds()
        .saturating_add(1)
        .max(1);
    usize::try_from(seconds).unwrap_or(usize::MAX)
}

fn forgotten_marker(json: &str) -> String {
    format!(
        "tokenless-forgotten:{}",
        hex::encode(Sha256::digest(json.as_bytes()))
    )
}

fn slot(name: &str) -> keyring::Result<KeyutilsCredential> {
    KeyutilsCredential::new_with_target(None, KEYCHAIN_SERVICE, name)
}

fn search(ring: KeyRing, description: &str) -> keyring::Result<Option<Key>> {
    match ring.search(description).map_err(decode_error) {
        Ok(key) => Ok(Some(key)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(error),
    }
}

// All OS login sessions of a UID publish into the same slot. Linking a new
// key with the same description atomically replaces the old link. No
// per-session copies of the slot can outlive that replacement.
struct Slot {
    native: KeyutilsCredential,
    user: KeyRing,
}

#[derive(Clone, Copy)]
struct StoredKey {
    secret: Key,
    companion: Option<Key>,
}

impl StoredKey {
    fn remove(self) -> keyring::Result<bool> {
        let removed = invalidate(self.secret)?;
        if let Some(index) = self.companion {
            invalidate(index)?;
        }
        Ok(removed)
    }

    fn direct(secret: Key) -> Self {
        Self {
            secret,
            companion: None,
        }
    }
}

impl Slot {
    fn open(name: &str) -> keyring::Result<Self> {
        let native = slot(name)?;
        let user = KeyRing::from_special_id(KeyRingIdentifier::User, true).map_err(decode_error)?;
        let thread =
            KeyRing::from_special_id(KeyRingIdentifier::Thread, true).map_err(decode_error)?;
        // Some PAM configurations give the caller a separate session ring.
        // Possess @u on this thread while accessing the shared slot.
        thread.link_keyring(user).map_err(decode_error)?;
        Ok(Self { native, user })
    }

    fn find(&self, description: &str) -> keyring::Result<Option<Key>> {
        for ring in [
            Some(self.user),
            self.native.persistent,
            Some(self.native.session),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(key) = search(ring, description)? {
                self.pin(key)?;
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    fn pin(&self, key: Key) -> keyring::Result<()> {
        self.native.session.link_key(key).map_err(decode_error)?;
        if let Some(ring) = self.native.persistent {
            ring.link_key(key).map_err(decode_error)?;
        }
        Ok(())
    }

    // A serial-specific marker lives only in the persistent ring. If an older
    // CLI replaces and then deletes the native key, the marker distinguishes
    // that deletion from expiration/recreation of the entire persistent ring.
    fn marker(key: Key) -> String {
        format!("tokenless-published:{}", key.get_id().as_raw_id())
    }

    // Install the marker before retaining a backup, including when importing
    // a stock login or restoring the primary after persistent-ring expiry.
    fn mark_primary(&self, ring: KeyRing, key: Key) -> keyring::Result<Key> {
        let description = Self::marker(key);
        if let Some(marker) = search(ring, &description)? {
            return Ok(marker);
        }
        #[derive(serde::Deserialize)]
        struct Deadline {
            expires_at: DateTime<Utc>,
        }
        let json = Zeroizing::new(key.read_to_vec().map_err(decode_error)?);
        let marker = ring.add_key(&description, b"1").map_err(decode_error)?;
        if let Ok(session) = serde_json::from_slice::<Deadline>(&json) {
            marker
                .set_timeout(ttl(session.expires_at))
                .map_err(decode_error)?;
        }
        Ok(marker)
    }

    fn native_key(&self) -> keyring::Result<Option<StoredKey>> {
        let Some(persistent) = self.native.persistent else {
            return Ok(self.find(&self.native.description)?.map(StoredKey::direct));
        };
        if let Some(key) = search(persistent, &self.native.description)? {
            let marker = self.mark_primary(persistent, key)?;
            self.user.link_key(key).map_err(decode_error)?;
            return Ok(Some(StoredKey {
                secret: key,
                companion: Some(marker),
            }));
        }
        let mut backup = search(self.user, &self.native.description)?;
        if backup.is_none() {
            backup = search(self.native.session, &self.native.description)?;
        }
        let Some(key) = backup else { return Ok(None) };
        if let Some(marker) = search(persistent, &Self::marker(key))? {
            // The first lookup may have preceded a concurrent publication.
            // Re-read the primary after observing the backup and its marker.
            if let Some(active) = search(persistent, &self.native.description)? {
                return Ok(Some(StoredKey {
                    secret: active,
                    companion: search(persistent, &Self::marker(active))?,
                }));
            }
            StoredKey {
                secret: key,
                companion: Some(marker),
            }
            .remove()?;
            return Ok(None);
        }
        // A session link may have survived a persistent-ring expiry.
        let marker = self.mark_primary(persistent, key)?;
        self.pin(key)?;
        Ok(Some(StoredKey {
            secret: key,
            companion: Some(marker),
        }))
    }

    fn lookup(&self) -> keyring::Result<Option<StoredKey>> {
        let native = self.native_key()?;
        let prefixed = search(
            self.user,
            &format!("tokenless-session:{}", self.native.description),
        )?
        .map(StoredKey::direct);
        let indexed = self.indexed_key()?;
        if let Some(active) = native {
            for displaced in [prefixed, indexed].into_iter().flatten() {
                displaced.remove()?;
            }
            return Ok(Some(active));
        }
        if prefixed.is_some() {
            if let Some(displaced) = indexed {
                displaced.remove()?;
            }
            return Ok(prefixed);
        }
        Ok(indexed)
    }

    fn indexed_key(&self) -> keyring::Result<Option<StoredKey>> {
        // Read credentials written by earlier versions. An empty historical
        // index must never hide a subsequent native-keyring login.
        let old_description = format!("tokenless-index:{}", self.native.description);
        if let Some(index) = self.find(&old_description)? {
            match read(index) {
                Ok(id) => {
                    let Ok(generation) = uuid::Uuid::parse_str(&id) else {
                        invalidate(index)?;
                        return Ok(None);
                    };
                    if let Some(key) = self.find(&format!("tokenless-login:{generation}"))? {
                        return Ok(Some(StoredKey {
                            secret: key,
                            companion: Some(index),
                        }));
                    }
                }
                Err(keyring::Error::NoEntry | keyring::Error::BadEncoding(_)) => (),
                Err(error) => return Err(error),
            }
            invalidate(index)?;
        }
        Ok(None)
    }

    fn publish(
        &self,
        json: &str,
        expires_at: DateTime<Utc>,
        previous: Option<StoredKey>,
    ) -> keyring::Result<()> {
        let ttl = ttl(expires_at);
        // Stage in a fresh thread ring so publication by this CLI replaces
        // the primary link atomically. Stock clients can still update in place.
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    let staging = KeyRing::from_special_id(KeyRingIdentifier::Thread, true)
                        .map_err(decode_error)?;
                    staging.link_keyring(self.user).map_err(decode_error)?;
                    let key = staging
                        .add_key(&self.native.description, json.as_bytes())
                        .map_err(decode_error)?;
                    key.set_timeout(ttl).map_err(decode_error)?;
                    let primary = self.native.persistent.unwrap_or(self.user);
                    if self.native.persistent.is_some() {
                        let marker = staging
                            .add_key(&Self::marker(key), b"1")
                            .map_err(decode_error)?;
                        marker.set_timeout(ttl).map_err(decode_error)?;
                        primary.link_key(marker).map_err(decode_error)?;
                    }
                    primary.link_key(key).map_err(decode_error)?;
                    // Keep a live Linux login usable across persistent-ring
                    // expiry. All new writers mirror the authoritative link,
                    // even when their publications overlap.
                    if primary != self.user {
                        for _ in 0..3 {
                            let Some(active) = search(primary, &self.native.description)? else {
                                break;
                            };
                            self.user.link_key(active).map_err(decode_error)?;
                            if search(primary, &self.native.description)? == Some(active) {
                                break;
                            }
                        }
                    } else if self.native.session != self.user {
                        self.native
                            .session
                            .link_keyring(self.user)
                            .map_err(decode_error)?;
                    }
                    Ok::<(), keyring::Error>(())
                })
                .map_err(|e| keyring::Error::PlatformFailure(Box::new(e)))?
                .join()
                .map_err(|_| {
                    keyring::Error::PlatformFailure(Box::new(std::io::Error::other(
                        "Linux sign-in key publication thread failed",
                    )))
                })?
        })?;
        if let Some(old) = previous {
            old.remove()?;
        }
        Ok(())
    }
}

fn lookup(name: &str) -> keyring::Result<Option<StoredKey>> {
    Slot::open(name)?.lookup()
}

// A lookup returns a serial, not a kernel reference. A replacement may
// displace that serial before the read. Retry against the current slot.
fn read_slot(
    name: &str,
    read_key: impl Fn(Key) -> keyring::Result<Zeroizing<String>>,
) -> keyring::Result<Option<(StoredKey, Zeroizing<String>)>> {
    for _ in 0..3 {
        let Some(key) = lookup(name)? else {
            return Ok(None);
        };
        match read_key(key.secret) {
            Ok(value) => return Ok(Some((key, value))),
            Err(keyring::Error::NoEntry) => continue,
            Err(error) => return Err(error),
        }
    }
    if lookup(name)?.is_none() {
        Ok(None)
    } else {
        Err(keyring::Error::NoEntry)
    }
}

fn read(key: Key) -> keyring::Result<Zeroizing<String>> {
    let bytes = key.read_to_vec().map_err(decode_error)?;
    String::from_utf8(bytes).map(Zeroizing::new).map_err(|e| {
        drop(Zeroizing::new(e.into_bytes()));
        keyring::Error::BadEncoding(Vec::new())
    })
}

impl Keychain {
    pub(super) fn has_entry(name: &str) -> keyring::Result<bool> {
        Ok(lookup(name)?.is_some())
    }

    pub(super) fn get(name: &str) -> keyring::Result<Option<Zeroizing<String>>> {
        let Some((_, value)) = read_slot(name, read)? else {
            return Ok(None);
        };
        let slot = Slot::open(name)?;
        if slot.find(&forgotten_marker(&value))?.is_some() {
            return Ok(None);
        }
        Ok(Some(value))
    }

    pub(super) fn set(name: &str, json: &str, expires_at: DateTime<Utc>) -> keyring::Result<()> {
        let slot = Slot::open(name)?;
        let previous = slot.lookup()?;
        slot.publish(json, expires_at, previous)
    }

    // A publish that stopped before retiring the previous login leaves it
    // behind the replacement: a session-ring link without a persistent ring,
    // or a legacy prefixed or indexed key. Logout retires every login the
    // slot still resolves to, not only the first.
    pub(super) fn remove(name: &str) -> keyring::Result<bool> {
        let mut removed = false;
        for _ in 0..8 {
            let Some(key) = lookup(name)? else {
                return Ok(removed);
            };
            removed |= key.remove()?;
        }
        Ok(removed)
    }
}

fn invalidate(key: Key) -> keyring::Result<bool> {
    match key.invalidate().map_err(decode_error) {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn remove_keychain_entry(
    name: &str,
    expected: Option<&str>,
) -> Result<Option<bool>, LauncherError> {
    let Some(token) = expected else {
        return keychain_outcome(name, "removing", Keychain::remove(name));
    };
    let Some(found) = keychain_outcome(name, "reading", read_slot(name, read))? else {
        return Ok(None);
    };
    let Some((_, json)) = found else {
        return Ok(Some(false));
    };
    let session = decode(name, &json)?;
    if session.key() != name || session.token != token {
        return Ok(Some(false));
    }
    // The stock CLI can update this serial between the read and an
    // invalidate. Suppress exactly the observed value until its token expires.
    keychain_outcome(
        name,
        "forgetting",
        forget_value(name, &json, session.expires_at),
    )
}

fn forget_value(name: &str, json: &str, expires_at: DateTime<Utc>) -> keyring::Result<bool> {
    let slot = Slot::open(name)?;
    let marker = slot
        .user
        .add_key(&forgotten_marker(json), b"1")
        .map_err(decode_error)?;
    marker.set_timeout(ttl(expires_at)).map_err(decode_error)?;
    slot.pin(marker)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expiry() -> DateTime<Utc> {
        Utc::now() + chrono::TimeDelta::hours(1)
    }

    #[test]
    fn session_link_survives_loss_of_the_persistent_link() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        let slot = match slot(&name) {
            Ok(slot) => slot,
            Err(e) if super::super::keychain_unavailable(&e) => return,
            Err(e) => panic!("{e}"),
        };
        let Some(ring) = slot.persistent else { return };
        use keyring::credential::CredentialApi;
        slot.set_password("saved").unwrap();
        let key = ring.search(&slot.description).unwrap();
        ring.unlink_key(key).unwrap();
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "saved");
        assert_eq!(ring.search(&slot.description).unwrap(), key);
        assert!(Keychain::remove(&name).unwrap());
    }

    #[test]
    fn logout_reclaims_the_slot_and_a_later_native_login_is_visible() {
        use keyring::credential::CredentialApi;
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let slot = Slot::open(&name).unwrap();
        let old_index = format!("tokenless-index:{}", slot.native.description);
        Keychain::set(&name, "saved", expiry()).unwrap();
        assert!(Keychain::remove(&name).unwrap());
        assert!(search(slot.user, &slot.native.description)
            .unwrap()
            .is_none());
        assert!(search(slot.user, &old_index).unwrap().is_none());

        // Both a missing generation and a malformed pointer are recoverable.
        let missing = uuid::Uuid::new_v4().to_string();
        for pointer in [missing.as_bytes(), b"damaged legacy generation", &[0xff]] {
            slot.user.add_key(&old_index, pointer).unwrap();
            slot.native.set_password("later").unwrap();
            assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "later");
            assert!(search(slot.user, &old_index).unwrap().is_none());
            assert!(Keychain::remove(&name).unwrap());
        }
    }

    #[test]
    fn logout_after_an_interrupted_publish_leaves_no_earlier_login() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let slot = Slot::open(&name).unwrap();
        // The earlier login stays linked in the session ring when a publish
        // stops before retiring it.
        slot.native
            .session
            .add_key(&slot.native.description, b"earlier")
            .unwrap();
        slot.publish("replacement", expiry(), None).unwrap();
        assert_eq!(
            Keychain::get(&name).unwrap().unwrap().as_str(),
            "replacement"
        );

        assert!(Keychain::remove(&name).unwrap());
        assert!(Keychain::get(&name).unwrap().is_none());
    }

    #[test]
    fn stock_and_current_clis_follow_the_latest_login_without_a_logout() {
        use keyring::credential::CredentialApi;
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let slot = Slot::open(&name).unwrap();
        Keychain::set(&name, "first", expiry()).unwrap();
        assert_eq!(slot.native.get_password().unwrap(), "first");
        slot.native.set_password("second").unwrap();
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "second");
        Keychain::set(&name, "third", expiry()).unwrap();
        assert_eq!(slot.native.get_password().unwrap(), "third");
        assert!(Keychain::remove(&name).unwrap());
        assert!(matches!(
            slot.native.get_password(),
            Err(keyring::Error::NoEntry)
        ));
        assert!(Keychain::get(&name).unwrap().is_none());
    }

    #[test]
    fn an_old_cli_can_replace_then_delete_a_login_without_reviving_the_uid_copy() {
        use keyring::credential::CredentialApi;
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        if slot(&name).unwrap().persistent.is_none() {
            return;
        }
        for stock in [false, true] {
            if stock {
                slot(&name).unwrap().set_password("first").unwrap();
            } else {
                Keychain::set(&name, "first", expiry()).unwrap();
            }
            assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "first");
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        keyutils_raw::keyctl_join_session_keyring(None).unwrap();
                        let native = slot(&name).unwrap();
                        native.set_password("second").unwrap();
                        native.delete_credential().unwrap();
                    })
                    .join()
                    .unwrap()
            });
            assert!(Keychain::get(&name).unwrap().is_none());
        }
    }

    #[test]
    fn a_new_os_session_recovers_from_the_persistent_ring_alone() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let slot = Slot::open(&name).unwrap();
        let Some(persistent) = slot.native.persistent else {
            return;
        };
        Keychain::set(&name, "saved", expiry()).unwrap();
        let key = search(persistent, &slot.native.description)
            .unwrap()
            .unwrap();
        slot.user.unlink_key(key).unwrap();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    keyutils_raw::keyctl_join_session_keyring(None).unwrap();
                    assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "saved");
                })
                .join()
                .unwrap()
        });
        assert!(Keychain::remove(&name).unwrap());
    }

    #[test]
    fn live_indexed_login_is_readable_and_its_index_is_retired_on_replacement() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let slot = Slot::open(&name).unwrap();
        let id = uuid::Uuid::new_v4();
        let index = format!("tokenless-index:{}", slot.native.description);
        let generation = format!("tokenless-login:{id}");
        slot.user.add_key(&generation, b"first").unwrap();
        slot.user
            .add_key(&index, id.to_string().as_bytes())
            .unwrap();
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "first");
        Keychain::set(&name, "second", expiry()).unwrap();
        assert!(slot.find(&index).unwrap().is_none());
        assert!(slot.find(&generation).unwrap().is_none());
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "second");
        assert!(Keychain::remove(&name).unwrap());
    }

    #[test]
    fn conditional_forget_and_expiry_leave_no_index() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let slot = Slot::open(&name).unwrap();
        let old_index = format!("tokenless-index:{}", slot.native.description);
        let json = serde_json::json!({
            "server": name, "username": "reader", "totp_enrolled": false,
            "token": "fixture", "csrf_token": "fixture", "expires_at": expiry(),
        })
        .to_string();
        Keychain::set(&name, &json, expiry()).unwrap();
        assert_eq!(
            remove_keychain_entry(&name, Some("other")).unwrap(),
            Some(false)
        );
        assert_eq!(
            remove_keychain_entry(&name, Some("fixture")).unwrap(),
            Some(true)
        );
        assert!(Keychain::get(&name).unwrap().is_none());
        // The stock CLI can reuse this very serial. A delayed forget of the
        // first value must preserve the newly written login on both clients.
        use keyring::credential::CredentialApi;
        slot.native.get_password().unwrap();
        let previous = lookup(&name).unwrap().unwrap().secret;
        let replacement = json.replace("fixture", "replacement");
        slot.native.set_password(&replacement).unwrap();
        assert_eq!(lookup(&name).unwrap().unwrap().secret, previous);
        forget_value(&name, &json, expiry()).unwrap();
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), replacement);
        assert_eq!(slot.native.get_password().unwrap(), replacement);
        assert!(search(slot.user, &old_index).unwrap().is_none());
        Keychain::set(&name, &json, Utc::now()).unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while search(slot.user, &slot.native.description)
            .unwrap()
            .is_some()
        {
            assert!(
                std::time::Instant::now() < until,
                "expired slot still present"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(search(slot.user, &old_index).unwrap().is_none());
    }

    #[test]
    fn separate_os_sessions_share_one_slot_through_overlapping_logins_and_logout() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        let (a_tx, a_rx) = std::sync::mpsc::channel();
        let (b_tx, b_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            for (label, tx, rx) in [("first", a_tx, b_rx), ("second", b_tx, a_rx)] {
                let name = &name;
                scope.spawn(move || {
                    keyutils_raw::keyctl_join_session_keyring(None).unwrap();
                    let slot = Slot::open(name).unwrap();
                    let previous = slot.lookup().unwrap();
                    assert!(previous.is_none());
                    // Both writers have observed the same empty slot.
                    tx.send(()).unwrap();
                    rx.recv().unwrap();
                    slot.publish(label, expiry(), previous).unwrap();
                    tx.send(()).unwrap();
                    rx.recv().unwrap();
                    let winner = Keychain::get(name).unwrap().unwrap();
                    assert!(matches!(winner.as_str(), "first" | "second"));
                    tx.send(()).unwrap();
                    rx.recv().unwrap();
                    if label == "second" {
                        assert!(Keychain::remove(name).unwrap());
                    }
                    tx.send(()).unwrap();
                    rx.recv().unwrap();
                    assert!(Keychain::get(name).unwrap().is_none());
                });
            }
        });
    }

    #[test]
    fn reader_retries_a_key_replaced_after_lookup() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        Keychain::set(&name, "old", expiry()).unwrap();
        let new = "new";
        let replaced = std::cell::Cell::new(false);
        let (_, value) = read_slot(&name, |key| {
            if !replaced.replace(true) {
                Keychain::set(&name, new, expiry())?;
            }
            read(key)
        })
        .unwrap()
        .unwrap();
        assert_eq!(value.as_str(), new);
        assert!(Keychain::remove(&name).unwrap());
    }

    #[test]
    fn invalidating_the_observed_key_preserves_a_concurrent_replacement() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            eprintln!("kernel keyring unavailable: {e}");
            return;
        }
        Keychain::set(&name, "old", expiry()).unwrap();
        let new = "new";
        let old = lookup(&name).unwrap().unwrap().secret;
        KeyRing::from_special_id(KeyRingIdentifier::Thread, true)
            .unwrap()
            .link_key(old)
            .unwrap();
        Keychain::set(&name, new, expiry()).unwrap();
        match old.invalidate().map_err(decode_error) {
            Ok(()) | Err(keyring::Error::NoEntry) => (),
            Err(error) => panic!("{error}"),
        }
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), new);
        assert!(Keychain::remove(&name).unwrap());
    }
}
