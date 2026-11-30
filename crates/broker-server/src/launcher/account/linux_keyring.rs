// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Publish a fresh kernel key on each login. A conditional delete holds the
//! serial of the key it inspected, so a concurrent replacement survives even
//! across mount namespaces. No filesystem participates in a keyring update.

use super::{decode, keychain_outcome, Keychain, LauncherError, KEYCHAIN_SERVICE};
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

fn lookup(name: &str) -> keyring::Result<Option<Key>> {
    let slot = slot(name)?;
    if let Some(ring) = slot.persistent {
        if let Some(key) = search(ring, &slot.description)? {
            return Ok(Some(key));
        }
    }
    search(slot.session, &slot.description)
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

    pub(super) fn set(name: &str, json: &str) -> keyring::Result<()> {
        let slot = slot(name)?;
        let previous = lookup(name)?;
        // add_key updates a matching key in place. Stage in a fresh thread's
        // empty keyring, then KEYCTL_LINK atomically replaces the slot link.
        std::thread::scope(|scope| {
            let writer = std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    let staging = KeyRing::from_special_id(KeyRingIdentifier::Thread, true)
                        .map_err(decode_error)?;
                    let fresh = staging
                        .add_key(&slot.description, json.as_bytes())
                        .map_err(decode_error)?;
                    slot.session.link_key(fresh).map_err(decode_error)?;
                    if let Some(ring) = slot.persistent {
                        ring.link_key(fresh).map_err(decode_error)?;
                    }
                    // Retire direct links to the displaced credential held by
                    // other login sessions, even after the persistent ring expires.
                    if let Some(old) = previous {
                        invalidate(old)?;
                    }
                    Ok(())
                })
                .map_err(|e| keyring::Error::PlatformFailure(Box::new(e)))?;
            writer.join().map_err(|_| {
                keyring::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "keyring writer terminated",
                )))
            })?
        })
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

    #[test]
    fn session_link_survives_loss_of_the_persistent_link() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        let slot = match slot(&name) {
            Ok(slot) => slot,
            Err(e) if super::super::keychain_unavailable(&e) => return,
            Err(e) => panic!("{e}"),
        };
        let Some(ring) = slot.persistent else { return };
        for legacy in [true, false] {
            if legacy {
                use keyring::credential::CredentialApi;
                slot.set_password("saved").unwrap();
            } else {
                Keychain::set(&name, "saved").unwrap();
            }
            let key = ring.search(&slot.description).unwrap();
            ring.unlink_key(key).unwrap();
            assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "saved");
            assert!(Keychain::remove(&name).unwrap());
        }
    }

    #[test]
    fn reader_retries_a_key_replaced_after_lookup() {
        let name = format!("test-{}", uuid::Uuid::new_v4());
        if let Err(e) = Keychain::has_entry(&name) {
            assert!(super::super::keychain_unavailable(&e), "{e}");
            return;
        }
        Keychain::set(&name, "old").unwrap();
        let replaced = std::cell::Cell::new(false);
        let (_, value) = read_slot(&name, |key| {
            if !replaced.replace(true) {
                Keychain::set(&name, "new")?;
            }
            read(key)
        })
        .unwrap()
        .unwrap();
        assert_eq!(value.as_str(), "new");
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
        Keychain::set(&name, "old").unwrap();
        let old = lookup(&name).unwrap().unwrap();
        KeyRing::from_special_id(KeyRingIdentifier::Thread, true)
            .unwrap()
            .link_key(old)
            .unwrap();
        Keychain::set(&name, "new").unwrap();
        match old.invalidate().map_err(decode_error) {
            Ok(()) | Err(keyring::Error::NoEntry) => (),
            Err(error) => panic!("{error}"),
        }
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "new");
        assert!(Keychain::remove(&name).unwrap());
    }
}
