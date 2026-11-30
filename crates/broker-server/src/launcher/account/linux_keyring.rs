// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Publish a fresh kernel key on each login. A conditional delete holds the
//! serial of the key it inspected, so a concurrent replacement survives even
//! across mount namespaces. No filesystem participates in a keyring update.

use super::{decode, keychain_outcome, Keychain, LauncherError, KEYCHAIN_SERVICE};
use chrono::{DateTime, Utc};
use keyring::keyutils::{decode_error, KeyutilsCredential};
use linux_keyutils::{Key, KeyRing, KeyRingIdentifier};
use zeroize::Zeroizing;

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

// The index is updated in place in the UID keyring. Concurrent writers
// therefore link the same index serial into their session and persistent
// rings. Each login's secret is a separate immutable key. Forgetting it
// invalidates only that generation and never reopens a displaced login.
struct Slot {
    native: KeyutilsCredential,
    user: KeyRing,
    index: String,
}

impl Slot {
    fn open(name: &str) -> keyring::Result<Self> {
        let native = slot(name)?;
        let user = KeyRing::from_special_id(KeyRingIdentifier::User, true).map_err(decode_error)?;
        let thread =
            KeyRing::from_special_id(KeyRingIdentifier::Thread, true).map_err(decode_error)?;
        // Some PAM configurations give the caller a separate session ring.
        // Possess @u on this thread while accessing the shared index.
        thread.link_keyring(user).map_err(decode_error)?;
        let index = format!("tokenless-index:{}", native.description);
        Ok(Self {
            native,
            user,
            index,
        })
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

    fn lookup(&self) -> keyring::Result<Option<Key>> {
        let Some(index) = self.find(&self.index)? else {
            return self.find(&self.native.description);
        };
        for _ in 0..3 {
            let id = read(index)?;
            let generation = uuid::Uuid::parse_str(&id).map_err(|_| {
                keyring::Error::Invalid("session index".into(), "invalid generation".into())
            })?;
            match self.find(&format!("tokenless-login:{generation}")) {
                Ok(Some(key)) => return Ok(Some(key)),
                Ok(None) | Err(keyring::Error::NoEntry) => {
                    if read(index)?.as_str() == id.as_str() {
                        return Ok(None);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(keyring::Error::PlatformFailure(Box::new(
            std::io::Error::other("the saved sign-in changed repeatedly during lookup"),
        )))
    }

    fn publish(
        &self,
        json: &str,
        expires_at: DateTime<Utc>,
        previous: Option<Key>,
    ) -> keyring::Result<()> {
        let id = uuid::Uuid::new_v4();
        // Allocate before publishing. A displaced generation can remain
        // pinned by another OS session, so limit its lifetime at creation.
        let ttl = expires_at
            .signed_duration_since(Utc::now())
            .num_seconds()
            .saturating_add(1)
            .max(1);
        let staging =
            KeyRing::from_special_id(KeyRingIdentifier::Thread, true).map_err(decode_error)?;
        let fresh = staging
            .add_key(&format!("tokenless-login:{id}"), json.as_bytes())
            .map_err(decode_error)?;
        fresh
            .set_timeout(usize::try_from(ttl).unwrap_or(usize::MAX))
            .map_err(decode_error)?;
        self.user.link_key(fresh).map_err(decode_error)?;
        self.pin(fresh)?;
        let index = self
            .user
            .add_key(&self.index, id.to_string().as_bytes())
            .map_err(decode_error)?;
        self.pin(index)?;
        if let Some(old) = previous {
            invalidate(old)?;
        }
        Ok(())
    }
}

fn lookup(name: &str) -> keyring::Result<Option<Key>> {
    Slot::open(name)?.lookup()
}

// A lookup returns a serial, not a kernel reference. A replacement may
// displace that serial before the read. Retry against the current slot.
fn read_slot(
    name: &str,
    read_key: impl Fn(Key) -> keyring::Result<Zeroizing<String>>,
) -> keyring::Result<Option<(Key, Zeroizing<String>)>> {
    for _ in 0..3 {
        let Some(key) = lookup(name)? else {
            return Ok(None);
        };
        match read_key(key) {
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
        Ok(read_slot(name, read)?.map(|(_, value)| value))
    }

    pub(super) fn set(name: &str, json: &str, expires_at: DateTime<Utc>) -> keyring::Result<()> {
        let slot = Slot::open(name)?;
        let previous = slot.lookup()?;
        slot.publish(json, expires_at, previous)
    }

    pub(super) fn remove(name: &str) -> keyring::Result<bool> {
        let Some(key) = lookup(name)? else {
            return Ok(false);
        };
        invalidate(key)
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
    let Some((key, json)) = found else {
        return Ok(Some(false));
    };
    if decode(name, &json)?.token != token {
        return Ok(Some(false));
    }
    keychain_outcome(name, "removing", invalidate(key))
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

        let saved = "saved";
        Keychain::set(&name, saved, expiry()).unwrap();
        let key = lookup(&name).unwrap().unwrap();
        ring.unlink_key(key).unwrap();
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), saved);
        assert_eq!(
            ring.search(key.metadata().unwrap().get_description())
                .unwrap(),
            key
        );
        assert!(Keychain::remove(&name).unwrap());
    }

    #[test]
    fn reading_in_another_os_session_pins_the_index_and_secret_there() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        Keychain::set(&name, "saved", expiry()).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                keyutils_raw::keyctl_join_session_keyring(None).unwrap();
                let slot = Slot::open(&name).unwrap();
                assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "saved");
                let index = search(slot.user, &slot.index).unwrap().unwrap();
                let id = read(index).unwrap();
                let secret = search(slot.user, &format!("tokenless-login:{}", id.as_str()))
                    .unwrap()
                    .unwrap();
                // Unlink only succeeds for a direct link in this reader's ring.
                slot.native.session.unlink_key(index).unwrap();
                slot.native.session.unlink_key(secret).unwrap();
            });
        });
        assert!(Keychain::remove(&name).unwrap());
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
        let old = lookup(&name).unwrap().unwrap();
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
