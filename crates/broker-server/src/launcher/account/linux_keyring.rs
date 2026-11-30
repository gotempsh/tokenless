// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Publish a fresh kernel key on each login. A conditional delete holds the
//! serial of the key it inspected, so a concurrent replacement survives even
//! across mount namespaces. No filesystem participates in a keyring update.

use super::{decode, keychain_outcome, Keychain, LauncherError, KEYCHAIN_SERVICE};
use keyring::keyutils::{decode_error, KeyutilsCredential};
use linux_keyutils::{Key, KeyRing, KeyRingIdentifier};
use zeroize::Zeroizing;

fn slot(name: &str) -> keyring::Result<(KeyRing, String)> {
    let slot = KeyutilsCredential::new_with_target(None, KEYCHAIN_SERVICE, name)?;
    Ok((slot.persistent.unwrap_or(slot.session), slot.description))
}

fn lookup(name: &str) -> keyring::Result<Option<Key>> {
    let (ring, description) = slot(name)?;
    match ring.search(&description).map_err(decode_error) {
        Ok(key) => Ok(Some(key)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(error),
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
        lookup(name)?.map(read).transpose()
    }

    pub(super) fn set(name: &str, json: &str) -> keyring::Result<()> {
        let (ring, description) = slot(name)?;
        // add_key updates a matching key in place. Stage in a fresh thread's
        // empty keyring, then KEYCTL_LINK atomically replaces the slot link.
        std::thread::scope(|scope| {
            let writer = std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    let staging = KeyRing::from_special_id(KeyRingIdentifier::Thread, true)?;
                    let fresh = staging.add_key(&description, json.as_bytes())?;
                    ring.link_key(fresh)
                })
                .map_err(|e| keyring::Error::PlatformFailure(Box::new(e)))?;
            writer
                .join()
                .map_err(|_| {
                    keyring::Error::PlatformFailure(Box::new(std::io::Error::other(
                        "keyring writer terminated",
                    )))
                })?
                .map_err(decode_error)
        })
    }

    pub(super) fn remove(name: &str) -> keyring::Result<bool> {
        let Some(key) = lookup(name)? else {
            return Ok(false);
        };
        key.invalidate().map_err(decode_error)?;
        Ok(true)
    }
}

pub(super) fn remove_keychain_entry(
    name: &str,
    expected: Option<&str>,
) -> Result<Option<bool>, LauncherError> {
    let Some(found) = keychain_outcome(name, "finding", lookup(name))? else {
        return Ok(None);
    };
    let Some(key) = found else {
        return Ok(Some(false));
    };
    if let Some(token) = expected {
        let Some(json) = keychain_outcome(name, "reading", read(key))? else {
            return Ok(None);
        };
        if decode(name, &json)?.token != token {
            return Ok(Some(false));
        }
    }
    keychain_outcome(
        name,
        "removing",
        key.invalidate().map(|()| true).map_err(decode_error),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
        old.invalidate().unwrap();
        assert_eq!(Keychain::get(&name).unwrap().unwrap().as_str(), "new");
        assert!(Keychain::remove(&name).unwrap());
    }
}
