// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Acting as a person from the terminal: `tokenless login` signs in like the
//! console does and keeps the session in the OS keychain (or a private file
//! where there is none), and the commands
//! that set up a broker (`service add`, `proxy add`) use it. They go through
//! the same checks as the console: a person's session with its CSRF token,
//! and a fresh authenticator code when an action asks for one. API keys
//! cannot do these things.

#[cfg(target_os = "linux")]
mod linux_keyring;
mod sso;
pub use sso::{begin_browser_sign_in, BrowserSignIn};

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokenless_auth::cookie::{session_from_cookie_header, SESSION_COOKIE};
use tokenless_auth::csrf::CSRF_HEADER;
use tokenless_control::model::{
    AccessBundle, Alert, CredentialMeta, CredentialTest, Node, Page, ProxySession, Rule, Settings,
    StoredTemplate, Tripwire, Vault, VaultMember,
};
use tokenless_control::service::auth::{SignIn as SignInRecord, SignInsRevoked, UserSummary};
use tokenless_control::service::launcher_keys::{
    CreatedLauncherKey, LauncherKey, RevokedLauncherKey,
};
use tokenless_control::service::tripwires::CreatedTripwire;
use tokenless_core::authz::Role;
use tokenless_core::ids::{
    AlertId, ApiKeyId, BundleId, CredentialId, RuleId, SignInId, TripwireId, UserId, VaultId,
};
use tokenless_core::tripwire::TripwireKind;
use zeroize::Zeroizing;

use super::LauncherError;

const TIMEOUT: Duration = Duration::from_secs(30);
const KEYCHAIN_SERVICE: &str = "tokenless";

/// A console session kept between commands. The token is a credential: it
/// lives in the OS keychain, or in a file only its owner can read when this
/// machine has no usable keychain.
#[derive(Clone, Serialize, Deserialize)]
pub struct SavedSession {
    pub server: String,
    pub username: String,
    pub totp_enrolled: bool,
    pub token: String,
    pub csrf_token: String,
    pub expires_at: DateTime<Utc>,
    /// A `tokenless login --manage` sign-in, kept apart from the one `run`
    /// uses. Sessions saved before there were two are the `run` one.
    #[serde(default)]
    pub manage: bool,
}

/// What a sign-in from the command line is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInFor {
    /// `tokenless login`: only finds bundles and starts sessions, whatever
    /// the person's roles. Kept on the machines that run agents.
    Launch,
    /// `tokenless login --manage`: everything the person may do, for
    /// [`MANAGE_SIGN_IN_SECS`].
    Manage,
}

/// How long a `tokenless login --manage` sign-in lasts.
pub const MANAGE_SIGN_IN_SECS: u64 = 3600;

/// Where the `--manage` sign-in for `server` is kept.
pub fn manage_key(server: &str) -> String {
    format!("{server}#manage")
}

impl SavedSession {
    /// Where the session is kept: one entry for `run`'s sign-in and one
    /// for the `--manage` sign-in of each server.
    pub fn key(&self) -> String {
        if self.manage {
            manage_key(&self.server)
        } else {
            self.server.clone()
        }
    }
}

impl std::fmt::Debug for SavedSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedSession")
            .field("server", &self.server)
            .field("username", &self.username)
            .field("totp_enrolled", &self.totp_enrolled)
            .field("token", &"***")
            .field("csrf_token", &"***")
            .field("expires_at", &self.expires_at)
            .field("manage", &self.manage)
            .finish()
    }
}

/// Where sessions are kept, one per server.
pub trait SessionVault: Send + Sync {
    fn load(&self, server: &str) -> Result<Option<SavedSession>, LauncherError>;
    fn save(&self, session: &SavedSession) -> Result<(), LauncherError>;
    /// Returns whether there was one.
    fn delete(&self, server: &str) -> Result<bool, LauncherError>;
}

/// Coordinate keychain writers across processes regardless of HOME or XDG settings.
#[cfg(all(unix, not(target_os = "linux")))]
fn keychain_write_lock() -> Result<Vec<std::fs::File>, LauncherError> {
    keychain_lock_in(Path::new("/tmp"), nix::unistd::Uid::effective().as_raw())
}

#[cfg(all(unix, any(test, not(target_os = "linux"))))]
fn keychain_lock_in(parent: &Path, uid: u32) -> Result<Vec<std::fs::File>, LauncherError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let prefix = format!("tokenless-keychain-{uid}");
    let alternate_prefix = format!("{prefix}-");
    let primary = parent.join(&prefix);
    let ready = primary.join("private-lock-ready");
    let primary_private = || {
        primary
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0)
    };
    if primary_private() && ready.is_file() {
        return lock_in(&primary, "keychain.lock").map(|lock| vec![lock]);
    }
    let directories = || -> Result<Vec<PathBuf>, LauncherError> {
        let mut dirs = Vec::new();
        let entries = match parent.read_dir() {
            Ok(entries) => entries,
            // A search-only parent still permits creating the primary or
            // opening a private primary created by a concurrent writer.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if !primary_private() {
                    match std::fs::DirBuilder::new().mode(0o700).create(&primary) {
                        Ok(()) => (),
                        Err(err)
                            if err.kind() == std::io::ErrorKind::AlreadyExists
                                && primary_private() => {}
                        Err(err) => {
                            return Err(
                                SessionFiles::io(format!("creating {}", primary.display()))(err),
                            )
                        }
                    }
                }
                return Ok(vec![primary.clone()]);
            }
            Err(e) => return Err(SessionFiles::io("listing keychain lock directories".into())(e)),
        };
        for entry in entries {
            let entry = entry.map_err(SessionFiles::io("reading a lock directory entry".into()))?;
            let name = entry.file_name();
            if name != prefix.as_str() && !name.to_string_lossy().starts_with(&alternate_prefix) {
                continue;
            }
            let path = entry.path();
            let meta = match path.symlink_metadata() {
                Ok(meta) => meta,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(SessionFiles::io(format!("checking {}", path.display()))(
                        err,
                    ))
                }
            };
            if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 == 0 {
                dirs.push(path);
            }
        }
        dirs.sort_unstable();
        Ok(dirs)
    };
    let mut dirs = directories()?;
    if dirs.is_empty() {
        match std::fs::DirBuilder::new().mode(0o700).create(&primary) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if directories()?.is_empty() {
                    let _private_dir = tempfile::Builder::new()
                        .prefix(&alternate_prefix)
                        .permissions(std::fs::Permissions::from_mode(0o700))
                        .tempdir_in(parent)
                        .map_err(SessionFiles::io(
                            "creating a private keychain lock directory".into(),
                        ))?
                        .keep();
                }
            }
            Err(e) => {
                return Err(SessionFiles::io(format!("creating {}", primary.display()))(
                    e,
                ))
            }
        }
        dirs = directories()?;
    }
    if dirs.is_empty() {
        return Err(LauncherError::config(
            "the private keychain lock directory disappeared during setup",
        ));
    }
    // Concurrent first writers can create alternatives. Once published, the
    // directories persist. A later writer sees the earlier writer's lock;
    // acquiring them in the same order also prevents a cycle.
    let locks: Vec<_> = dirs
        .iter()
        .map(|dir| lock_in(dir, "keychain.lock"))
        .collect::<Result<_, _>>()?;
    // Publish the direct path only when no older alternative needs locking.
    // A later initializer will see this persistent primary in its own scan.
    if dirs.len() == 1 && dirs[0] == primary {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&ready)
            .map_err(SessionFiles::io(
                "marking the primary keychain lock ready".into(),
            ))?;
    }
    Ok(locks)
}

#[cfg(not(unix))]
fn keychain_write_lock() -> Result<std::fs::File, LauncherError> {
    let home = std::env::home_dir().ok_or_else(|| {
        LauncherError::config("cannot locate the OS user profile for the session-store lock")
    })?;
    lock_in(&home.join(".tokenless"), "keychain.lock")
}

fn lock_in(dir: &Path, name: &str) -> Result<std::fs::File, LauncherError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(SessionFiles::io(format!("creating {}", dir.display())))?;
    let path = dir.join(name);
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Keep the same inode between invocations. Closing the handle releases the
    // kernel lock, including if a process is interrupted during a write.
    let file = options
        .open(&path)
        .map_err(SessionFiles::io(format!("opening {}", path.display())))?;
    file.lock()
        .map_err(SessionFiles::io(format!("locking {}", path.display())))?;
    Ok(file)
}

/// The OS keychain: the macOS Keychain, the Linux kernel keyring or the
/// Windows Credential Manager.
pub struct Keychain;

impl Keychain {
    // Probe availability without decoding the old credential. Login and local
    // logout must be able to replace or remove even an unreadable entry.
    #[cfg(any(test, not(target_os = "linux")))]
    fn contains(entry: &keyring::Entry) -> Result<bool, keyring::Error> {
        match entry.get_secret() {
            Ok(bytes) => {
                drop(Zeroizing::new(bytes));
                Ok(true)
            }
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(e),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn has_entry(key: &str) -> Result<bool, keyring::Error> {
        Self::contains(&keyring::Entry::new(KEYCHAIN_SERVICE, key)?)
    }

    #[cfg(not(target_os = "linux"))]
    fn get(server: &str) -> Result<Option<Zeroizing<String>>, keyring::Error> {
        match keyring::Entry::new(KEYCHAIN_SERVICE, server)?.get_password() {
            Ok(json) => Ok(Some(Zeroizing::new(json))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn set(server: &str, json: &str, _expires_at: DateTime<Utc>) -> Result<(), keyring::Error> {
        keyring::Entry::new(KEYCHAIN_SERVICE, server)?.set_password(json)
    }

    #[cfg(not(target_os = "linux"))]
    fn remove(server: &str) -> Result<bool, keyring::Error> {
        match keyring::Entry::new(KEYCHAIN_SERVICE, server)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// The keychain cannot be used at all here, as opposed to failing on one
/// entry: Docker's default seccomp profile blocks the Linux kernel keyring,
/// and a headless machine may have no keychain service.
fn keychain_unavailable(e: &keyring::Error) -> bool {
    matches!(
        e,
        keyring::Error::PlatformFailure(_) | keyring::Error::NoStorageAccess(_)
    )
}

// If the keychain goes offline after the availability probe, continue with
// the separately locked file store. Other errors still belong to this entry.
fn keychain_outcome<T>(
    key: &str,
    operation: &'static str,
    result: Result<T, keyring::Error>,
) -> Result<Option<T>, LauncherError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if keychain_unavailable(&e) => Ok(None),
        Err(e) => Err(keychain(operation, key, e)),
    }
}

#[cfg(not(target_os = "linux"))]
fn remove_keychain_entry(key: &str, expected: Option<&str>) -> Result<Option<bool>, LauncherError> {
    match keychain_outcome(key, "reading", Keychain::has_entry(key))? {
        Some(true) => (),
        absent => return Ok(absent),
    }
    let _lock = keychain_write_lock()?;
    if let Some(token) = expected {
        match keychain_outcome(key, "reading", Keychain::get(key))? {
            None => return Ok(None),
            Some(Some(json)) if decode(key, &json)?.token == token => (),
            _ => return Ok(Some(false)),
        }
    }
    keychain_outcome(key, "removing", Keychain::remove(key))
}

#[cfg(target_os = "linux")]
use linux_keyring::remove_keychain_entry;

fn removal_result(
    key: &str,
    expected: Option<&str>,
    keychain: Option<bool>,
    file_removed: bool,
) -> Result<bool, LauncherError> {
    if expected.is_some() && keychain.is_none() && !file_removed {
        return Err(LauncherError::config(format!("keychain unavailable while removing the revoked sign-in for {key}; local cleanup could not be confirmed")));
    }
    Ok(keychain == Some(true) || file_removed)
}

fn keychain(operation: &'static str, server: &str, e: keyring::Error) -> LauncherError {
    LauncherError::Keychain {
        operation,
        server: server.to_string(),
        reason: e.to_string(),
    }
}

fn encode(session: &SavedSession) -> Result<Zeroizing<String>, LauncherError> {
    serde_json::to_string(session)
        .map(Zeroizing::new)
        .map_err(|e| LauncherError::Keychain {
            operation: "saving",
            server: session.server.clone(),
            reason: e.to_string(),
        })
}

fn decode(server: &str, json: &str) -> Result<SavedSession, LauncherError> {
    serde_json::from_str(json).map_err(|e| LauncherError::Keychain {
        operation: "reading",
        server: server.to_string(),
        reason: format!("the saved session is unreadable ({e}); run tokenless login"),
    })
}

// OS keychains may compare names case-insensitively. URL paths and session
// purposes are part of the credential boundary on every backend.
fn decode_slot(key: &str, json: &str) -> Result<Option<SavedSession>, LauncherError> {
    let session = decode(key, json)?;
    Ok((session.key() == key).then_some(session))
}

impl SessionVault for Keychain {
    fn load(&self, server: &str) -> Result<Option<SavedSession>, LauncherError> {
        match Self::get(server).map_err(|e| keychain("reading", server, e))? {
            Some(json) => decode_slot(server, &json),
            None => Ok(None),
        }
    }

    fn save(&self, session: &SavedSession) -> Result<(), LauncherError> {
        #[cfg(not(target_os = "linux"))]
        let _lock = keychain_write_lock()?;
        Self::set(&session.key(), &encode(session)?, session.expires_at)
            .map_err(|e| keychain("saving", &session.server, e))
    }

    fn delete(&self, server: &str) -> Result<bool, LauncherError> {
        #[cfg(not(target_os = "linux"))]
        let _lock = keychain_write_lock()?;
        Self::remove(server).map_err(|e| keychain("removing", server, e))
    }
}

/// Sessions in files only their owner can read (`0600` in a `0700`
/// directory), one per server, for machines without a usable keychain.
pub struct SessionFiles {
    dir: PathBuf,
}

impl SessionFiles {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `$XDG_CONFIG_HOME/tokenless/sessions`, or
    /// `~/.config/tokenless/sessions`.
    pub fn default_dir() -> Option<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|h| !h.is_empty())
                    .map(|home| PathBuf::from(home).join(".config"))
            })?;
        Some(config.join("tokenless").join("sessions"))
    }

    pub fn path(&self, server: &str) -> PathBuf {
        let name: String = server
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.dir.join(format!("{name}.json"))
    }

    fn io(context: String) -> impl FnOnce(std::io::Error) -> LauncherError {
        move |source| LauncherError::Io { context, source }
    }
}

impl SessionVault for SessionFiles {
    fn load(&self, server: &str) -> Result<Option<SavedSession>, LauncherError> {
        let path = self.path(server);
        let json = match std::fs::read_to_string(&path) {
            Ok(json) => Zeroizing::new(json),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Self::io(format!("reading {}", path.display()))(e)),
        };
        decode_slot(server, &json)
    }

    fn save(&self, session: &SavedSession) -> Result<(), LauncherError> {
        let _lock = lock_in(&self.dir, "files.lock")?;
        self.save_locked(session)
    }

    fn delete(&self, server: &str) -> Result<bool, LauncherError> {
        let _lock = lock_in(&self.dir, "files.lock")?;
        self.delete_locked(server)
    }
}

impl SessionFiles {
    fn save_locked(&self, session: &SavedSession) -> Result<(), LauncherError> {
        use std::io::Write;
        let json = encode(session)?;
        let path = self.path(&session.key());
        let tmp = path.with_extension("tmp");
        // A leftover temporary file may have wider permissions; the mode
        // below only applies to a file this call creates.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Self::io(format!("removing {}", tmp.display()))(e)),
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(Self::io(format!("writing {}", tmp.display())))?;
        file.write_all(json.as_bytes())
            .map_err(Self::io(format!("writing {}", tmp.display())))?;
        drop(file);
        std::fs::rename(&tmp, &path).map_err(Self::io(format!("replacing {}", path.display())))
    }

    fn delete_locked(&self, server: &str) -> Result<bool, LauncherError> {
        let path = self.path(server);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Self::io(format!("removing {}", path.display()))(e)),
        }
    }
}

/// Where `tokenless login` put the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    Keychain,
    /// The keychain was unavailable for `reason`.
    File {
        path: PathBuf,
        reason: String,
    },
}

/// The keychain, falling back to [`SessionFiles`] when this machine has no
/// usable keychain. Only that case falls back: any other keychain error
/// is returned.
pub struct SessionStore {
    files: Option<SessionFiles>,
}

impl SessionStore {
    pub fn new(files: Option<SessionFiles>) -> Self {
        Self { files }
    }

    /// The keychain, and files in [`SessionFiles::default_dir`].
    pub fn system() -> Self {
        Self::new(SessionFiles::default_dir().map(SessionFiles::new))
    }

    fn files(&self, server: &str, e: keyring::Error) -> Result<&SessionFiles, LauncherError> {
        self.files.as_ref().ok_or_else(|| LauncherError::Keychain {
            operation: "saving",
            server: server.to_string(),
            reason: format!(
                "{e}, and HOME is not set, so there is nowhere else to keep it; set HOME, or use an API key (TOKENLESS_API_KEY)"
            ),
        })
    }

    /// Saves the session and says where it went.
    pub fn store(&self, session: &SavedSession) -> Result<Stored, LauncherError> {
        let key = session.key();
        // A file-only installation can work even with no OS account profile.
        if let Err(e) = Keychain::has_entry(&key) {
            if keychain_unavailable(&e) {
                return self.store_file(session, e);
            }
            return Err(keychain("reading", &key, e));
        }
        #[cfg(not(target_os = "linux"))]
        let _lock = keychain_write_lock()?;
        let json = encode(session)?;
        match Keychain::set(&key, &json, session.expires_at) {
            Ok(()) => {
                // A file from a time without a keychain is now stale.
                if let Some(files) = &self.files {
                    if files.path(&key).try_exists().map_err(SessionFiles::io(
                        "checking for a previous session file".into(),
                    ))? {
                        files.delete(&key)?;
                    }
                }
                Ok(Stored::Keychain)
            }
            Err(e) if keychain_unavailable(&e) => self.store_file(session, e),
            Err(e) => Err(keychain("saving", &session.server, e)),
        }
    }

    fn store_file(
        &self,
        session: &SavedSession,
        e: keyring::Error,
    ) -> Result<Stored, LauncherError> {
        let reason = e.to_string();
        let files = self.files(&session.server, e)?;
        files.save(session)?;
        Ok(Stored::File {
            path: files.path(&session.key()),
            reason,
        })
    }
}

fn load_keychain_session(key: &str) -> Result<Option<SavedSession>, LauncherError> {
    match keychain_outcome(key, "reading", Keychain::get(key))?.flatten() {
        Some(json) => decode_slot(key, &json),
        None => Ok(None),
    }
}

impl SessionVault for SessionStore {
    fn load(&self, server: &str) -> Result<Option<SavedSession>, LauncherError> {
        if let Some(session) = load_keychain_session(server)? {
            return Ok(Some(session));
        }
        match &self.files {
            Some(files) => files.load(server),
            None => Ok(None),
        }
    }

    fn save(&self, session: &SavedSession) -> Result<(), LauncherError> {
        self.store(session).map(|_| ())
    }

    fn delete(&self, server: &str) -> Result<bool, LauncherError> {
        self.remove(server, None)
    }
}

impl SessionStore {
    /// Remove only matching credentials, including when the keychain and file
    /// fallback contain different generations of the same sign-in.
    pub fn forget(&self, session: &SavedSession) -> Result<bool, LauncherError> {
        self.remove(&session.key(), Some(&session.token))
    }

    fn remove(&self, key: &str, expected: Option<&str>) -> Result<bool, LauncherError> {
        let matches = |s: &SavedSession| expected.is_none_or(|token| token == s.token);
        // Skip locks for absent entries. Re-read any present entry under the
        // same lock used to replace it before removing it.
        let keychain = remove_keychain_entry(key, expected);
        let mut file_removed = false;
        if let Some(files) = &self.files {
            if files
                .path(key)
                .try_exists()
                .map_err(SessionFiles::io("checking for a saved session file".into()))?
            {
                let _lock = lock_in(&files.dir, "files.lock")?;
                if expected.is_none() || files.load(key)?.is_some_and(|s| matches(&s)) {
                    file_removed = files.delete_locked(key)?;
                }
            }
        }
        removal_result(key, expected, keychain?, file_removed)
    }
}

/// Sessions held in memory, for tests.
#[derive(Default)]
pub struct MemoryVault {
    sessions: Mutex<HashMap<String, SavedSession>>,
}

impl SessionVault for MemoryVault {
    fn load(&self, server: &str) -> Result<Option<SavedSession>, LauncherError> {
        Ok(self
            .sessions
            .lock()
            .map_err(|_| LauncherError::config("session store lock poisoned"))?
            .get(server)
            .cloned())
    }

    fn save(&self, session: &SavedSession) -> Result<(), LauncherError> {
        self.sessions
            .lock()
            .map_err(|_| LauncherError::config("session store lock poisoned"))?
            .insert(session.key(), session.clone());
        Ok(())
    }

    fn delete(&self, server: &str) -> Result<bool, LauncherError> {
        Ok(self
            .sessions
            .lock()
            .map_err(|_| LauncherError::config("session store lock poisoned"))?
            .remove(server)
            .is_some())
    }
}

/// Asks the person at the terminal for something secret.
pub trait Prompter: Send + Sync {
    fn secret(&self, label: &str) -> Result<Zeroizing<String>, LauncherError>;
}

#[derive(Deserialize, Default)]
struct Problem {
    #[serde(default)]
    title: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    code: String,
}

impl Problem {
    /// A proxy can return an arbitrarily large error document, even without Content-Length.
    async fn read(mut response: reqwest::Response) -> Self {
        const LIMIT: usize = 16 * 1024;
        let fallback = Self {
            title: response
                .status()
                .canonical_reason()
                .unwrap_or("HTTP error")
                .into(),
            detail: "the broker returned no readable problem details".into(),
            code: String::new(),
        };
        let mut bytes = Zeroizing::new(Vec::new());
        while let Ok(chunk) = response.chunk().await {
            let Some(chunk) = chunk else {
                return serde_json::from_slice(&bytes).unwrap_or(fallback);
            };
            if chunk.len() > LIMIT - bytes.len() {
                break;
            }
            bytes.extend_from_slice(&chunk);
        }
        fallback
    }
}

fn json_request(builder: reqwest::RequestBuilder, body: Option<Bytes>) -> reqwest::RequestBuilder {
    match body {
        Some(bytes) => builder
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes),
        None => builder,
    }
}

fn normalise(server: &str) -> Result<String, LauncherError> {
    let base = server.trim().trim_end_matches('/').to_string();
    if base.starts_with("http://") || base.starts_with("https://") {
        Ok(base)
    } else {
        Err(LauncherError::config(format!(
            "--server '{base}' must start with http:// or https://"
        )))
    }
}

/// How the CLI names itself to the control plane, so a person's list of
/// sign-ins tells a `tokenless login` apart from a browser.
pub const USER_AGENT: &str = concat!("tokenless/", env!("CARGO_PKG_VERSION"));

fn http_client(base: &str) -> Result<reqwest::Client, LauncherError> {
    let fail = |reason: String| LauncherError::Http {
        operation: "building the HTTP client",
        url: base.to_string(),
        reason,
    };
    crate::outbound_tls::client_builder("management API client", &crate::outbound_tls::trust(&[]))
        .map_err(|e| fail(e.source.to_string()))?
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .connect_timeout(Duration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(|e| fail(e.to_string()))
}

/// A one-time token that enrols a proxy.
#[derive(Deserialize)]
pub struct JoinToken {
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinToken")
            .field("token", &"***")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// What a sign-in attempt led to.
pub enum SignIn {
    Done(SavedSession),
    /// The password was right and the account has an authenticator: try
    /// again with its code.
    CodeNeeded,
}

#[derive(Deserialize)]
struct LoginReply {
    user: UserSummary,
    csrf_token: String,
    expires_at: DateTime<Utc>,
}

/// Signs in with a username and password (and the authenticator code, when
/// the account has one), for `purpose`.
pub async fn sign_in(
    server: &str,
    username: &str,
    password: &str,
    code: Option<&str>,
    purpose: SignInFor,
) -> Result<SignIn, LauncherError> {
    const OP: &str = "signing in";
    let base = normalise(server)?;
    let url = format!("{base}/api/v1/auth/login");
    let mut body = match purpose {
        SignInFor::Launch => {
            json!({ "username": username, "password": password, "scope": "launch" })
        }
        SignInFor::Manage => json!({
            "username": username,
            "password": password,
            "scope": "full",
            "ttl_secs": MANAGE_SIGN_IN_SECS,
        }),
    };
    if let Some(code) = code.map(str::trim).filter(|c| !c.is_empty()) {
        body["totp_code"] = json!(code);
    }
    let response = http_client(&base)?
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| LauncherError::Http {
            operation: OP,
            url: url.clone(),
            reason: e.to_string(),
        })?;
    let status = response.status();
    if !status.is_success() {
        let problem = Problem::read(response).await;
        if problem.code == "second_factor_required" {
            return Ok(SignIn::CodeNeeded);
        }
        return Err(LauncherError::Api {
            operation: OP,
            status: status.as_u16(),
            title: problem.title,
            detail: problem.detail,
        });
    }
    let token = response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(session_from_cookie_header)
        .map(str::to_string)
        .ok_or_else(|| LauncherError::Http {
            operation: OP,
            url: url.clone(),
            reason: "the reply carried no session cookie".into(),
        })?;
    let reply: LoginReply = response.json().await.map_err(|e| LauncherError::Http {
        operation: OP,
        url: url.clone(),
        reason: format!("unexpected response body: {e}"),
    })?;
    Ok(SignIn::Done(SavedSession {
        server: base,
        username: reply.user.username,
        totp_enrolled: reply.user.totp_enrolled,
        token,
        csrf_token: reply.csrf_token,
        expires_at: reply.expires_at,
        manage: purpose == SignInFor::Manage,
    }))
}

/// How many items a list call asks for at a time: the API's maximum.
const PAGE_SIZE: usize = 100;

/// The sessions `sessions` found, and whether more matched past its
/// limit.
#[derive(Debug, Clone)]
pub struct Sessions {
    pub sessions: Vec<ProxySession>,
    pub more: bool,
}

/// Which sessions `ConsoleClient::sessions` lists.
#[derive(Debug, Clone)]
pub enum SessionScope {
    /// Every vault the person can see.
    Everywhere,
    Vault(VaultId),
    Bundle(BundleId),
}

/// The management API as the signed-in person.
pub struct ConsoleClient<'p> {
    http: reqwest::Client,
    session: SavedSession,
    prompter: &'p dyn Prompter,
}

/// Only paths inside the broker management API may carry CLI authentication.
fn validate_api_path(path: &str) -> Result<(), LauncherError> {
    let encoded_path = path.split('?').next().unwrap_or_default();
    let expected = format!("/api/v1{encoded_path}");
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
        || path.chars().any(char::is_control)
        || !reqwest::Url::parse(&format!("https://broker.invalid{expected}"))
            .is_ok_and(|u| u.path() == expected)
    {
        return Err(LauncherError::config(
            "expected a broker-relative API path such as /vaults",
        ));
    }
    Ok(())
}

/// Validate the transport before a raw management operation can send sign-in material.
pub fn management_base(server: &str) -> Result<String, LauncherError> {
    sso::secure_base(server)
}

/// Only the proxy session's own discovery and revocation endpoints accept its bearer.
pub fn validate_session_route(method: &Method, path: &str) -> Result<(), LauncherError> {
    validate_api_path(path)?;
    if !matches!(
        (method.as_str(), path.split('?').next().unwrap_or_default()),
        ("GET", "/sessions/self") | ("POST", "/sessions/revoke-self")
    ) {
        return Err(LauncherError::config(
            "--session-token-file is for GET /sessions/self or POST /sessions/revoke-self",
        ));
    }
    Ok(())
}

/// Call a management endpoint without a person’s saved sign-in.
pub async fn session_or_public_request(
    server: &str,
    method: Method,
    path: &str,
    body: Option<Bytes>,
    session_token: Option<&str>,
) -> Result<reqwest::Response, LauncherError> {
    let base = management_base(server)?;
    if session_token.is_some() {
        validate_session_route(&method, path)?;
    } else {
        validate_api_path(path)?;
    }
    let req = http_client(&base)?.request(method, format!("{base}/api/v1{path}"));
    let req = if let Some(token) = session_token {
        req.bearer_auth(token)
    } else {
        req
    };
    let response = json_request(req, body)
        .send()
        .await
        .map_err(|e| LauncherError::Http {
            operation: "calling the management API",
            url: base,
            reason: e.without_url().to_string(),
        })?;
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let problem = Problem::read(response).await;
    Err(LauncherError::Api {
        operation: "calling the management API",
        status,
        title: problem.title,
        detail: problem.detail,
    })
}

impl<'p> ConsoleClient<'p> {
    /// The saved session for `server`, or an error saying to sign in. A
    /// live `--manage` sign-in comes first: the other only starts sessions.
    pub fn open(
        vault: &dyn SessionVault,
        server: &str,
        prompter: &'p dyn Prompter,
    ) -> Result<Self, LauncherError> {
        let base = normalise(server)?;
        let live = |s: &SavedSession| s.server == base && s.expires_at > Utc::now();
        let session = match vault
            .load(&manage_key(&base))?
            .filter(|s| s.manage && live(s))
        {
            Some(session) => session,
            None => vault
                .load(&base)?
                .filter(|s| !s.manage && live(s))
                .ok_or_else(|| LauncherError::NotSignedIn {
                    server: base.clone(),
                })?,
        };
        Ok(Self {
            http: http_client(&base)?,
            session,
            prompter,
        })
    }

    pub fn session(&self) -> &SavedSession {
        &self.session
    }

    async fn send(
        &self,
        method: &Method,
        path: &str,
        body: Option<Bytes>,
        operation: &'static str,
    ) -> Result<reqwest::Response, LauncherError> {
        let url = format!("{}/api/v1{path}", self.session.server);
        let request = self
            .http
            .request(method.clone(), &url)
            .header(
                reqwest::header::COOKIE,
                format!("{SESSION_COOKIE}={}", self.session.token),
            )
            .header(CSRF_HEADER, &self.session.csrf_token);
        json_request(request, body)
            .send()
            .await
            .map_err(|e| LauncherError::Http {
                operation,
                url: self.session.server.clone(),
                reason: e.without_url().to_string(),
            })
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
        operation: &'static str,
    ) -> Result<T, LauncherError> {
        let bytes = body.map(|value| Bytes::from(value.to_string()));
        let response = self
            .request(method, path, bytes, operation)
            .await
            .map_err(|error| {
                // Named commands use this signal to offer sign-in when a saved session has expired.
                if matches!(&error, LauncherError::Api { status: 401, operation: failed, .. } if *failed == operation) {
                    LauncherError::NotSignedIn {
                        server: self.session.server.clone(),
                    }
                } else {
                    error
                }
            })?;
        let text = response.text().await.map_err(|e| LauncherError::Http {
            operation,
            url: path.to_string(),
            reason: e.to_string(),
        })?;
        // Some replies (204) have no body.
        let text = if text.is_empty() { "null" } else { &text };
        serde_json::from_str(text).map_err(|e| LauncherError::Http {
            operation,
            url: path.to_string(),
            reason: format!("unexpected response body: {e}"),
        })
    }

    /// Make a console request with the same session, CSRF and step-up handling as named commands.
    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        operation: &'static str,
    ) -> Result<reqwest::Response, LauncherError> {
        validate_api_path(path)?;
        let mut stepped_up = false;
        loop {
            let response = self.send(&method, path, body.clone(), operation).await?;
            let status = response.status();
            if status.is_success() {
                return Ok(response);
            }
            let problem = Problem::read(response).await;
            if problem.code == "step_up_required" && !stepped_up {
                self.step_up().await?;
                stepped_up = true;
                continue;
            }
            return Err(LauncherError::Api {
                operation,
                status: status.as_u16(),
                title: problem.title,
                detail: problem.detail,
            });
        }
    }

    /// Confirms it is still the person at the keyboard, as the console asks
    /// before sensitive actions.
    async fn step_up(&self) -> Result<(), LauncherError> {
        #[derive(Deserialize)]
        struct Identity {
            user: UserSummary,
            sso: Option<tokenless_control::service::sso::SsoSignIn>,
        }
        let response = self
            .send(
                &Method::GET,
                "/auth/me",
                None,
                "checking the sign-in method",
            )
            .await?;
        let response = sso::checked(response).await?;
        let identity: Identity = response.json().await.map_err(|e| LauncherError::Http {
            operation: "checking the sign-in method",
            url: format!("{}/api/v1/auth/me", self.session.server),
            reason: e.to_string(),
        })?;
        if let Some(sso) = identity.sso {
            return Err(LauncherError::config(format!(
                "this action needs a fresh single sign-on: run tokenless login --server {} --sso {} --manage, then retry",
                super::trust::shell_quote(&self.session.server), super::trust::shell_quote(&sso.slug)
            )));
        }
        let proof = if identity.user.totp_enrolled {
            json!({ "code": self.prompter.secret("Authenticator code")?.trim() })
        } else {
            json!({ "password": self.prompter.secret("Password")?.as_str() })
        };
        const OP: &str = "confirming it is you";
        let response = self
            .send(
                &Method::POST,
                "/auth/step-up",
                Some(Bytes::from(proof.to_string())),
                OP,
            )
            .await?;
        if response.status().is_success() {
            return Ok(());
        }
        let status = response.status().as_u16();
        let problem = Problem::read(response).await;
        Err(LauncherError::Api {
            operation: OP,
            status,
            title: problem.title,
            detail: problem.detail,
        })
    }

    pub async fn logout(&self) -> Result<(), LauncherError> {
        self.call::<serde_json::Value>(Method::POST, "/auth/logout", None, "signing out")
            .await
            .map(|_| ())
    }

    pub async fn templates(&self) -> Result<Vec<StoredTemplate>, LauncherError> {
        self.call(Method::GET, "/templates", None, "listing service templates")
            .await
    }

    /// Every item of a paginated list, `PAGE_SIZE` at a time.
    async fn pages<T: DeserializeOwned>(
        &self,
        path: &str,
        operation: &'static str,
    ) -> Result<Vec<T>, LauncherError> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut items = Vec::new();
        let mut page: u64 = 1;
        loop {
            let got: Page<T> = self
                .call(
                    Method::GET,
                    &format!("{path}{sep}page={page}&page_size={PAGE_SIZE}"),
                    None,
                    operation,
                )
                .await?;
            let fetched = got.items.len();
            items.extend(got.items);
            if fetched < PAGE_SIZE || u64::try_from(items.len()).unwrap_or(u64::MAX) >= got.total {
                break;
            }
            page += 1;
        }
        Ok(items)
    }

    pub async fn vaults(&self) -> Result<Vec<Vault>, LauncherError> {
        self.pages("/vaults", "listing vaults").await
    }

    pub async fn create_vault(&self, name: &str) -> Result<Vault, LauncherError> {
        self.call(
            Method::POST,
            "/vaults",
            Some(json!({ "name": name })),
            "creating the vault",
        )
        .await
    }

    pub async fn vault_members(&self, vault: &VaultId) -> Result<Vec<VaultMember>, LauncherError> {
        self.pages(
            &format!("/vaults/{vault}/members"),
            "listing the vault's members",
        )
        .await
    }

    /// Adds a person to the vault, or changes their role there.
    pub async fn put_vault_member(
        &self,
        vault: &VaultId,
        username: &str,
        role: Role,
    ) -> Result<VaultMember, LauncherError> {
        self.call(
            Method::PUT,
            &format!("/vaults/{vault}/members"),
            Some(json!({ "username": username, "role": role })),
            "setting the person's role in the vault",
        )
        .await
    }

    pub async fn remove_vault_member(
        &self,
        vault: &VaultId,
        user: &UserId,
    ) -> Result<(), LauncherError> {
        self.call::<serde_json::Value>(
            Method::DELETE,
            &format!("/vaults/{vault}/members/{user}"),
            None,
            "removing the person from the vault",
        )
        .await
        .map(|_| ())
    }

    /// An instance admin joins the vault as one of its admins.
    pub async fn join_vault(&self, vault: &VaultId) -> Result<VaultMember, LauncherError> {
        self.call(
            Method::POST,
            &format!("/vaults/{vault}/join"),
            None,
            "joining the vault",
        )
        .await
    }

    pub async fn bundles(&self, vault: &VaultId) -> Result<Vec<AccessBundle>, LauncherError> {
        self.pages(
            &format!("/vaults/{vault}/bundles"),
            "listing access bundles",
        )
        .await
    }

    pub async fn create_join_token(&self) -> Result<JoinToken, LauncherError> {
        self.call(
            Method::POST,
            "/nodes/join-tokens",
            Some(json!({})),
            "creating a proxy join token",
        )
        .await
    }

    /// A launcher key for `bundle` (a name or id). Creating one is new
    /// access, so the server may ask to confirm it is you first.
    pub async fn create_launcher_key(
        &self,
        vault: &VaultId,
        request: &serde_json::Value,
    ) -> Result<CreatedLauncherKey, LauncherError> {
        self.call(
            Method::POST,
            &format!("/vaults/{vault}/launcher-keys"),
            Some(request.clone()),
            "creating the launcher key",
        )
        .await
    }

    /// The vault's launcher keys, revoked and expired ones included.
    pub async fn launcher_keys(&self, vault: &VaultId) -> Result<Vec<LauncherKey>, LauncherError> {
        self.pages(
            &format!("/vaults/{vault}/launcher-keys"),
            "listing launcher keys",
        )
        .await
    }

    /// Revokes the key and ends the live sessions it started.
    pub async fn revoke_launcher_key(
        &self,
        vault: &VaultId,
        id: &ApiKeyId,
    ) -> Result<RevokedLauncherKey, LauncherError> {
        self.call(
            Method::POST,
            &format!("/vaults/{vault}/launcher-keys/{id}/revoke"),
            Some(json!({})),
            "revoking the launcher key",
        )
        .await
    }

    /// A new tripwire in `vault`, with its decoy and how to plant it.
    pub async fn create_tripwire(
        &self,
        vault: &VaultId,
        name: &str,
        kind: TripwireKind,
    ) -> Result<CreatedTripwire, LauncherError> {
        self.call(
            Method::POST,
            &format!("/vaults/{vault}/tripwires"),
            Some(json!({ "name": name, "kind": kind })),
            "creating the tripwire",
        )
        .await
    }

    pub async fn tripwires(&self, vault: &VaultId) -> Result<Vec<Tripwire>, LauncherError> {
        self.pages(&format!("/vaults/{vault}/tripwires"), "listing tripwires")
            .await
    }

    pub async fn delete_tripwire(&self, id: &TripwireId) -> Result<Tripwire, LauncherError> {
        self.call(
            Method::DELETE,
            &format!("/tripwires/{id}"),
            None,
            "deleting the tripwire",
        )
        .await
    }

    /// The signed-in person's sign-ins, the current one marked.
    pub async fn sign_ins(&self) -> Result<Vec<SignInRecord>, LauncherError> {
        self.pages("/auth/sign-ins", "listing your sign-ins").await
    }

    /// Stop as soon as either the target or the current sign-in is identified.
    pub async fn is_current_sign_in(&self, target: SignInId) -> Result<bool, LauncherError> {
        for number in 1u64.. {
            let page: Page<SignInRecord> = self
                .call(
                    Method::GET,
                    &format!("/auth/sign-ins?page={number}&page_size={PAGE_SIZE}"),
                    None,
                    "identifying the sign-in being revoked",
                )
                .await?;
            for row in &page.items {
                if row.id == target || row.current {
                    return Ok(row.id == target && row.current);
                }
            }
            if page.items.len() < PAGE_SIZE || number.saturating_mul(PAGE_SIZE as u64) >= page.total
            {
                break;
            }
        }
        Err(LauncherError::config(
            "could not identify the current sign-in before revocation",
        ))
    }

    /// The newest alerts, up to `limit`; only those not acknowledged
    /// unless `all`.
    pub async fn alerts(&self, all: bool, limit: u64) -> Result<Page<Alert>, LauncherError> {
        self.call(
            Method::GET,
            &format!("/alerts?open={}&page_size={limit}", !all),
            None,
            "listing alerts",
        )
        .await
    }

    /// Every alert not acknowledged yet, newest first.
    pub async fn open_alerts(&self) -> Result<Vec<Alert>, LauncherError> {
        self.every_alert(false).await
    }

    /// Every alert, newest first; only those not acknowledged unless `all`.
    pub async fn every_alert(&self, all: bool) -> Result<Vec<Alert>, LauncherError> {
        self.pages(&format!("/alerts?open={}", !all), "listing alerts")
            .await
    }

    pub async fn acknowledge_alert(&self, id: &AlertId) -> Result<Alert, LauncherError> {
        self.call(
            Method::POST,
            &format!("/alerts/{id}/acknowledge"),
            Some(json!({})),
            "acknowledging the alert",
        )
        .await
    }

    /// Ends one of the signed-in person's sign-ins.
    pub async fn revoke_sign_in(&self, id: &SignInId) -> Result<(), LauncherError> {
        self.call::<serde_json::Value>(
            Method::POST,
            &format!("/auth/sign-ins/{id}/revoke"),
            Some(json!({})),
            "ending the sign-in",
        )
        .await
        .map(|_| ())
    }

    /// Ends every sign-in of the signed-in person but this one.
    pub async fn revoke_other_sign_ins(&self) -> Result<SignInsRevoked, LauncherError> {
        self.call(
            Method::POST,
            "/auth/sign-ins/revoke-others",
            Some(json!({})),
            "signing out everywhere else",
        )
        .await
    }

    /// Everyone with an account, for an admin.
    pub async fn users(&self) -> Result<Vec<UserSummary>, LauncherError> {
        self.pages("/users", "listing people").await
    }

    /// Resolve the target with the acting administrator's credentials.
    pub async fn username_by_id(&self, id: UserId) -> Result<String, LauncherError> {
        for number in 1u64.. {
            let page: Page<UserSummary> = self
                .call(
                    Method::GET,
                    &format!("/users?page={number}&page_size={PAGE_SIZE}"),
                    None,
                    "identifying the account affected by revocation",
                )
                .await?;
            let last = page.items.len() < PAGE_SIZE
                || number.saturating_mul(PAGE_SIZE as u64) >= page.total;
            if let Some(user) = page.items.into_iter().find(|user| user.id == id) {
                return Ok(user.username);
            }
            if last {
                break;
            }
        }
        Err(LauncherError::config(format!(
            "could not identify user {id} for saved sign-in cleanup"
        )))
    }

    /// Someone's sign-ins, for an admin.
    pub async fn user_sign_ins(&self, user: &UserId) -> Result<Vec<SignInRecord>, LauncherError> {
        self.pages(&format!("/users/{user}/sign-ins"), "listing their sign-ins")
            .await
    }

    /// Signs someone out everywhere, for an admin.
    pub async fn revoke_user_sign_ins(
        &self,
        user: &UserId,
    ) -> Result<SignInsRevoked, LauncherError> {
        self.call(
            Method::POST,
            &format!("/users/{user}/sign-ins/revoke"),
            Some(json!({})),
            "signing them out everywhere",
        )
        .await
    }

    /// Snapshot the opposite local session slot before submitting a revocation.
    pub fn other_saved_client(
        &self,
        vault: &dyn SessionVault,
    ) -> Result<Option<Self>, LauncherError> {
        let key = if self.session.manage {
            self.session.server.clone()
        } else {
            manage_key(&self.session.server)
        };
        let Some(session) = vault.load(&key)? else {
            return Ok(None);
        };
        if session.server != self.session.server {
            return Err(LauncherError::config(
                "the other saved login points to a different broker",
            ));
        }
        Ok(Some(Self {
            session,
            http: self.http.clone(),
            prompter: self.prompter,
        }))
    }

    // Revocation acts on server sessions. Either backend can contain a distinct
    // saved token for the same slot, even when ordinary loading prefers the keychain.
    pub fn saved_for_cleanup(&self, store: &SessionStore) -> Vec<SavedSession> {
        let mut sessions = Vec::new();
        for key in [
            self.session.server.clone(),
            manage_key(&self.session.server),
        ] {
            let credential = load_keychain_session(&key);
            let file = store
                .files
                .as_ref()
                .map_or(Ok(None), |files| files.load(&key));
            for result in [credential, file] {
                match result {
                    Ok(Some(session)) if session.server == self.session.server => {
                        if !sessions.iter().any(|s: &SavedSession| s.key() == key && s.token == session.token) {
                            sessions.push(session);
                        }
                    }
                    Err(error) => eprintln!("Broker operation succeeded. Could not read a saved sign-in for cleanup: {error}"),
                    _ => (),
                }
            }
        }
        sessions
    }

    /// Recheck both slots after the broker commits. A login saved while the
    /// request was in flight can itself be among the revoked sessions.
    pub async fn reconcile_saved_sessions(
        &self,
        store: &SessionStore,
        sessions: Vec<SavedSession>,
        username: &str,
    ) {
        for session in sessions
            .into_iter()
            .filter(|session| session.username == username)
        {
            let result = async {
                let candidate = Self {
                    session,
                    http: self.http.clone(),
                    prompter: self.prompter,
                };
                match candidate.me().await {
                    Ok(_) => Ok(()),
                    Err(LauncherError::NotSignedIn { .. }) => {
                        store.forget(candidate.session()).map(|_| ())
                    }
                    Err(error) => Err(error),
                }
            }
            .await;
            if let Err(error) = result {
                eprintln!(
                    "Broker operation succeeded. Could not verify local sign-in cleanup: {error}"
                );
            }
        }
    }

    /// The signed-in person, which also proves the saved session still works.
    pub async fn me(&self) -> Result<UserSummary, LauncherError> {
        #[derive(Deserialize)]
        struct Me {
            user: UserSummary,
        }
        let me: Me = self
            .call(Method::GET, "/auth/me", None, "checking the session")
            .await?;
        Ok(me.user)
    }

    /// The instance's settings. Admins only.
    pub async fn settings(&self) -> Result<Settings, LauncherError> {
        self.call(Method::GET, "/settings", None, "reading settings")
            .await
    }

    /// The enrolled proxies. Needs a role that may see them.
    pub async fn nodes(&self) -> Result<Vec<Node>, LauncherError> {
        self.pages("/nodes", "listing proxies").await
    }

    /// The rules in `vault`.
    pub async fn rules(&self, vault: &VaultId) -> Result<Vec<Rule>, LauncherError> {
        self.pages(&format!("/vaults/{vault}/rules"), "listing rules")
            .await
    }

    /// One service.
    pub async fn credential(&self, id: &CredentialId) -> Result<CredentialMeta, LauncherError> {
        self.call(
            Method::GET,
            &format!("/credentials/{id}"),
            None,
            "reading the service",
        )
        .await
    }

    /// Tests a service with its template's test request; the outcome is
    /// also kept on the service.
    pub async fn test_service(&self, id: &CredentialId) -> Result<CredentialTest, LauncherError> {
        self.call(
            Method::POST,
            &format!("/credentials/{id}/validate"),
            None,
            "testing the service",
        )
        .await
    }

    /// The services in `vault`.
    pub async fn credentials(&self, vault: &VaultId) -> Result<Vec<CredentialMeta>, LauncherError> {
        self.pages(&format!("/vaults/{vault}/credentials"), "listing services")
            .await
    }

    /// The newest sessions in `scope`, up to `limit`; only the live ones
    /// (neither revoked nor expired) when `active`. Each page continues
    /// after the last session of the one before, not at an offset, so
    /// sessions minted or ended meanwhile neither repeat nor skip a row.
    pub async fn sessions(
        &self,
        scope: &SessionScope,
        active: bool,
        limit: usize,
    ) -> Result<Sessions, LauncherError> {
        let path = match scope {
            SessionScope::Everywhere => "/sessions".to_string(),
            SessionScope::Vault(vault) => format!("/vaults/{vault}/sessions"),
            SessionScope::Bundle(bundle) => format!("/bundles/{bundle}/sessions"),
        };
        let mut items: Vec<ProxySession> = Vec::new();
        let mut more = false;
        while items.len() < limit {
            let want = (limit - items.len()).min(PAGE_SIZE);
            let mut url = format!("{path}?active={active}&page_size={want}");
            if let Some(last) = items.last() {
                url.push_str(&format!(
                    "&after_created_at={}&after_id={}",
                    last.created_at.to_rfc3339_opts(SecondsFormat::AutoSi, true),
                    last.id
                ));
            }
            let got: Page<ProxySession> = self
                .call(Method::GET, &url, None, "listing sessions")
                .await?;
            let fetched = got.items.len();
            // After a cursor, `total` counts what is left from there.
            more = got.total > u64::try_from(fetched).unwrap_or(u64::MAX);
            items.extend(got.items);
            if fetched < want {
                break;
            }
        }
        items.truncate(limit);
        Ok(Sessions {
            sessions: items,
            more,
        })
    }
}

/// Whether a control plane answers at `server`: any HTTP answer counts,
/// since the check is not signed in. The error says why it does not.
pub async fn probe(server: &str) -> Result<String, String> {
    let base = normalise(server).map_err(|e| e.to_string())?;
    let client = crate::outbound_tls::client_builder(
        "management API client",
        &crate::outbound_tls::trust(&[]),
    )
    .map_err(|e| e.to_string())?
    .timeout(Duration::from_secs(5))
    .no_proxy()
    .build()
    .map_err(|e| e.to_string())?;
    client
        .get(format!("{base}/api/v1/auth/me"))
        .send()
        .await
        .map(|_| base)
        .map_err(|e| {
            if e.is_connect() {
                "nothing is listening there".to_string()
            } else if e.is_timeout() {
                "it did not answer within 5 seconds".to_string()
            } else {
                e.to_string()
            }
        })
}

/// The console page that adds a `template` service, with the vault and
/// bundle chosen when they exist. The person types the secret there, in
/// their browser, signed in as themselves.
pub fn add_service_url(
    server: &str,
    template: &str,
    vault: Option<&VaultId>,
    bundle: Option<&BundleId>,
) -> Result<String, LauncherError> {
    let base = normalise(server)?;
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let Some(vault) = vault {
        query.append_pair("vault", &vault.to_string());
    }
    if let Some(bundle) = bundle {
        query.append_pair("bundle", &bundle.to_string());
    }
    let query = query.finish();
    let template: String = url::form_urlencoded::byte_serialize(template.as_bytes()).collect();
    Ok(if query.is_empty() {
        format!("{base}/#/add-service/{template}")
    } else {
        format!("{base}/#/add-service/{template}?{query}")
    })
}

/// `tokenless service add`: a service from a template, its rule, and its
/// place in an access bundle, like the console's Add a service.
#[derive(Debug)]
pub struct AddService {
    /// Destination host overrides. Empty uses the template defaults.
    pub hosts: Vec<String>,
    pub template_id: String,
    pub name: Option<String>,
    /// Created when no vault has this name.
    pub vault: String,
    /// Joined when the vault has a bundle of this name, created otherwise.
    pub bundle: Option<String>,
    pub read_only: bool,
}

#[derive(Debug)]
pub struct AddedService {
    pub vault: Vault,
    pub vault_created: bool,
    pub credential: CredentialMeta,
    pub rule: Rule,
    pub bundle: Option<(AccessBundle, bool)>,
    /// How the control plane's test of the new credential went.
    pub test: Option<CredentialTest>,
}

/// The approved template to add a service from: the newest version of `id`.
pub fn pick_template(
    templates: Vec<StoredTemplate>,
    id: &str,
) -> Result<StoredTemplate, LauncherError> {
    let wanted = id.trim().to_ascii_lowercase();
    templates
        .into_iter()
        .filter(|t| {
            t.template.id == wanted
                && t.status == tokenless_control::model::TemplateStatus::Approved
        })
        .max_by_key(|t| t.template.version)
        .ok_or_else(|| {
            LauncherError::config(format!(
                "no approved template '{wanted}'; the console's Templates page lists them"
            ))
        })
}

impl ConsoleClient<'_> {
    /// Adds the service. `fields` holds the template's credential fields;
    /// they are sent once over this connection and stored encrypted.
    pub async fn add_service(
        &self,
        plan: &AddService,
        template: &StoredTemplate,
        fields: BTreeMap<String, Zeroizing<String>>,
    ) -> Result<AddedService, LauncherError> {
        // Checked before anything is stored, so a bad name cannot leave a
        // stored credential behind.
        if let Some(bundle) = &plan.bundle {
            tokenless_control::service::bundles::validate_bundle_name(bundle)
                .map_err(|e| LauncherError::config(e.to_string()))?;
        }
        let vault_name = plan.vault.trim();
        let (vault, vault_created) = match self
            .vaults()
            .await?
            .into_iter()
            .find(|v| v.name == vault_name)
        {
            Some(v) => (v, false),
            None => (self.create_vault(vault_name).await?, true),
        };
        let name = plan
            .name
            .clone()
            .unwrap_or_else(|| template.template.id.clone());
        let body = json!({
            "name": name,
            "template_id": template.template.id,
            "template_version": template.template.version,
            "host_override": plan.hosts,
            "fields": fields.iter().map(|(k, v)| (k.clone(), v.as_str().to_string())).collect::<BTreeMap<_, _>>(),
        });
        /// The service, and the test the control plane ran on it (absent
        /// from one that predates tests).
        #[derive(Deserialize)]
        struct Saved {
            #[serde(flatten)]
            credential: CredentialMeta,
            #[serde(default)]
            test: Option<CredentialTest>,
        }
        let Saved { credential, test } = self
            .call(
                Method::POST,
                &format!("/vaults/{}/credentials", vault.id),
                Some(body),
                "saving the service",
            )
            .await?;
        drop(fields);
        let partly = |step: &'static str| {
            let (service, vault) = (credential.name.clone(), vault.name.clone());
            move |source: LauncherError| LauncherError::PartlyAdded {
                service,
                vault,
                step,
                source: Box::new(source),
            }
        };
        let rule = self
            .create_rule(&vault.id, &credential.id, &name, plan.read_only)
            .await
            .map_err(partly("creating its rule"))?;
        let bundle = match &plan.bundle {
            None => None,
            Some(bundle_name) => Some(
                self.join_bundle(&vault.id, bundle_name, &rule.id)
                    .await
                    .map_err(partly("adding it to the access bundle"))?,
            ),
        };
        Ok(AddedService {
            vault,
            vault_created,
            credential,
            rule,
            bundle,
            test,
        })
    }

    async fn create_rule(
        &self,
        vault: &VaultId,
        credential: &CredentialId,
        name: &str,
        read_only: bool,
    ) -> Result<Rule, LauncherError> {
        let mut body = json!({ "name": name, "credential_id": credential });
        if read_only {
            body["methods"] = json!(["GET", "HEAD"]);
        }
        self.call(
            Method::POST,
            &format!("/vaults/{vault}/rules"),
            Some(body),
            "creating the service's rule",
        )
        .await
    }

    /// Adds the rule to the vault's bundle of this name, creating it when
    /// there is none. Returns the bundle and whether it was created.
    async fn join_bundle(
        &self,
        vault: &VaultId,
        name: &str,
        rule: &RuleId,
    ) -> Result<(AccessBundle, bool), LauncherError> {
        let name = name.trim();
        match self
            .bundles(vault)
            .await?
            .into_iter()
            .find(|b| b.name == name)
        {
            None => {
                let bundle = self
                    .call(
                        Method::POST,
                        &format!("/vaults/{vault}/bundles"),
                        Some(json!({ "name": name, "rule_ids": [rule] })),
                        "creating the access bundle",
                    )
                    .await?;
                Ok((bundle, true))
            }
            Some(existing) => {
                let mut rule_ids: Vec<RuleId> = existing.rule_ids.clone();
                if !rule_ids.contains(rule) {
                    rule_ids.push(*rule);
                }
                let id: BundleId = existing.id;
                let bundle = self
                    .call(
                        Method::PATCH,
                        &format!("/bundles/{id}"),
                        Some(json!({ "rule_ids": rule_ids })),
                        "adding the service to the access bundle",
                    )
                    .await?;
                Ok((bundle, false))
            }
        }
    }
}

/// The node API address for a management API URL: same host, port 8443,
/// which is where `tokenless serve` listens by default.
pub fn default_control_url(server: &str) -> Result<String, LauncherError> {
    let base = normalise(server)?;
    let url = reqwest::Url::parse(&base)
        .map_err(|e| LauncherError::config(format!("--server '{base}' is not a URL: {e}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| LauncherError::config(format!("--server '{base}' has no host")))?;
    // An IPv6 host comes back already bracketed.
    Ok(format!("https://{host}:8443"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_keychain_during_removal_allows_file_cleanup() {
        let unavailable =
            keyring::Error::NoStorageAccess(Box::new(std::io::Error::other("offline")));
        let offline = keychain_outcome::<bool>("broker", "reading", Err(unavailable)).unwrap();
        assert!(removal_result("broker", Some("revoked"), offline, false).is_err());
        assert!(removal_result("broker", Some("revoked"), offline, true).unwrap());
        assert!(!removal_result("broker", Some("revoked"), Some(false), false).unwrap());
        assert!(keychain_outcome::<bool>(
            "broker",
            "removing",
            Err(keyring::Error::BadEncoding(vec![0xff]))
        )
        .is_err());
    }

    #[test]
    fn damaged_keychain_entries_can_be_replaced_and_removed() {
        let entry =
            keyring::Entry::new_with_credential(Box::<keyring::mock::MockCredential>::default());
        assert!(!Keychain::contains(&entry).unwrap());
        entry.set_secret(&[0xff]).unwrap();
        assert!(entry.get_password().is_err());
        assert!(Keychain::contains(&entry).unwrap());
        entry.set_password("replacement").unwrap();
        assert_eq!(entry.get_password().unwrap(), "replacement");
        entry.set_secret(&[0xff]).unwrap();
        assert!(Keychain::contains(&entry).unwrap());
        entry.delete_credential().unwrap();
        assert!(!Keychain::contains(&entry).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn established_primary_lock_needs_no_directory_listing() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let uid = nix::unistd::Uid::effective().as_raw();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o300)).unwrap();
        let acquired = keychain_lock_in(tmp.path(), uid).unwrap();
        let inode = acquired[0].metadata().unwrap().ino();
        drop(acquired);
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o300)).unwrap();
        let again = keychain_lock_in(tmp.path(), uid);
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(again.unwrap()[0].metadata().unwrap().ino(), inode);
    }

    #[cfg(unix)]
    #[test]
    fn private_keychain_directory_coordinates_writers_and_refuses_links() {
        let tmp = tempfile::tempdir().unwrap();
        let uid = nix::unistd::Uid::effective().as_raw();
        let public_dir = std::fs::File::open(tmp.path()).unwrap();
        public_dir.lock().unwrap();
        let occupied = tmp.path().join(format!("tokenless-keychain-{uid}"));
        std::os::unix::fs::symlink(tmp.path(), &occupied).unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        let parent = tmp.path().to_owned();
        let first_writer = std::thread::spawn(move || sent.send(keychain_lock_in(&parent, uid)));
        let result = received.recv_timeout(Duration::from_secs(5));
        drop(public_dir);
        first_writer.join().unwrap().unwrap();
        let lock = result
            .expect("first login must not wait on a public directory lock")
            .unwrap();
        std::fs::remove_file(occupied).unwrap();
        let parent = tmp.path().to_owned();
        let other = std::thread::spawn(move || keychain_lock_in(&parent, uid).unwrap());
        let first = std::os::unix::fs::MetadataExt::ino(&lock[0].metadata().unwrap());
        drop(lock);
        assert_eq!(
            first,
            std::os::unix::fs::MetadataExt::ino(&other.join().unwrap()[0].metadata().unwrap())
        );
        assert!(!tmp.path().join("keychain.lock").exists());
    }

    #[test]
    fn the_node_api_is_on_8443_of_the_same_host() {
        assert_eq!(
            default_control_url("http://127.0.0.1:8080").unwrap(),
            "https://127.0.0.1:8443"
        );
        assert_eq!(
            default_control_url("https://broker.example.com/").unwrap(),
            "https://broker.example.com:8443"
        );
        assert_eq!(
            default_control_url("http://[::1]:8080").unwrap(),
            "https://[::1]:8443"
        );
        assert!(default_control_url("broker.example.com").is_err());
    }

    #[test]
    fn saved_sessions_never_print_their_token() {
        let s = SavedSession {
            server: "http://127.0.0.1:8080".into(),
            username: "admin".into(),
            totp_enrolled: false,
            token: "cbs_secret-token".into(),
            csrf_token: "csrf-secret".into(),
            expires_at: Utc::now(),
            manage: false,
        };
        let shown = format!("{s:?}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    #[test]
    fn memory_vault_keeps_one_session_per_server() {
        let vault = MemoryVault::default();
        let s = SavedSession {
            server: "http://a".into(),
            username: "admin".into(),
            totp_enrolled: false,
            token: "t".into(),
            csrf_token: "c".into(),
            expires_at: Utc::now(),
            manage: false,
        };
        vault.save(&s).unwrap();
        assert!(vault.load("http://a").unwrap().is_some());
        assert!(vault.load("http://b").unwrap().is_none());
        assert!(vault.delete("http://a").unwrap());
        assert!(!vault.delete("http://a").unwrap());
    }

    fn session(server: &str) -> SavedSession {
        SavedSession {
            server: server.into(),
            username: "admin".into(),
            totp_enrolled: false,
            token: "cbs_file-token".into(),
            csrf_token: "c".into(),
            expires_at: Utc::now(),
            manage: false,
        }
    }

    async fn serve_test_api(router: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        (base, task)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn reconciliation_removes_a_revoked_file_hidden_by_a_live_keychain_login() {
        use axum::{http::StatusCode, routing::get, Router};
        let (base, task) = serve_test_api(Router::new().route(
            "/api/v1/auth/me",
            get(|| async { StatusCode::UNAUTHORIZED }),
        ))
        .await;
        let dir = tempfile::tempdir().unwrap();
        let files = SessionFiles::new(dir.path());
        let store = SessionStore::new(Some(SessionFiles::new(dir.path())));
        for manage in [false, true] {
            let active = SavedSession {
                manage,
                expires_at: Utc::now() + chrono::Duration::hours(1),
                ..session(&base)
            };
            if let Err(error) = Keychain::has_entry(&active.key()) {
                assert!(keychain_unavailable(&error), "{error}");
                task.abort();
                return;
            }
            assert_eq!(store.store(&active).unwrap(), Stored::Keychain);
            let revoked = SavedSession {
                username: "other".into(),
                token: "revoked-fixture".into(),
                ..active.clone()
            };
            files.save(&revoked).unwrap();
            let client = ConsoleClient::open(&store, &base, &ExpectedPrompt("unused")).unwrap();
            let saved = client.saved_for_cleanup(&store);
            client
                .reconcile_saved_sessions(&store, saved, &revoked.username)
                .await;
            assert!(files.load(&revoked.key()).unwrap().is_none());
            assert_eq!(
                store.load(&active.key()).unwrap().unwrap().token,
                active.token
            );
            store.delete(&active.key()).unwrap();
        }
        task.abort();
    }

    struct ExpectedPrompt(&'static str);

    impl Prompter for ExpectedPrompt {
        fn secret(&self, label: &str) -> Result<Zeroizing<String>, LauncherError> {
            assert_eq!(label, self.0);
            Ok(Zeroizing::new("test-proof".into()))
        }
    }

    #[tokio::test]
    async fn step_up_uses_current_enrollment_in_both_directions() {
        use axum::{
            routing::{get, post},
            Json, Router,
        };
        for enrolled in [true, false] {
            let app = Router::new()
                .route("/api/v1/auth/me", get(move || async move {
                    Json(json!({"user": {"id":UserId::new(), "username":"operator", "role":"admin",
                        "created_at":Utc::now(),"totp_enrolled":enrolled}}))
                }))
                .route("/api/v1/auth/step-up", post(move |Json(proof): Json<serde_json::Value>| async move {
                    let field = if enrolled { "code" } else { "password" };
                    assert_eq!(proof, json!({(field):"test-proof"}));
                    axum::http::StatusCode::NO_CONTENT
                }));
            let (base, task) = serve_test_api(app).await;
            let prompt = ExpectedPrompt(if enrolled {
                "Authenticator code"
            } else {
                "Password"
            });
            let mut saved = session(&base);
            saved.totp_enrolled = !enrolled;
            let client = ConsoleClient {
                http: http_client(&base).unwrap(),
                session: saved,
                prompter: &prompt,
            };
            client.step_up().await.unwrap();
            task.abort();
        }
    }

    #[tokio::test]
    async fn both_request_modes_stop_reading_an_oversized_chunked_problem() {
        use axum::{body::Body, http::StatusCode, routing::get, Router};
        use futures_util::{stream, StreamExt};
        let app = Router::new().route(
            "/api/v1/error",
            get(|| async {
                // No Content-Length and no end-of-stream. The reader must stop at its byte limit.
                let chunks =
                    stream::iter([Ok::<_, std::io::Error>(Bytes::from(vec![b' '; 32 * 1024]))])
                        .chain(stream::pending());
                (StatusCode::BAD_GATEWAY, Body::from_stream(chunks))
            }),
        );
        let (base, task) = serve_test_api(app).await;
        let client = ConsoleClient {
            http: http_client(&base).unwrap(),
            session: session(&base),
            prompter: &ExpectedPrompt("unused"),
        };
        for anonymous in [true, false] {
            let result = tokio::time::timeout(Duration::from_secs(3), async {
                if anonymous {
                    session_or_public_request(&base, Method::GET, "/error", None, None).await
                } else {
                    client
                        .request(Method::GET, "/error", None, "testing error handling")
                        .await
                }
            })
            .await
            .expect("the error reader waited for an unbounded body");
            assert!(matches!(
                result,
                Err(LauncherError::Api { status: 502, .. })
            ));
        }
        task.abort();
    }

    #[tokio::test]
    async fn public_device_login_refuses_remote_http_before_connecting() {
        for path in ["/auth/cli/start", "/auth/cli/poll"] {
            let error = session_or_public_request(
                "http://broker.example.invalid",
                Method::POST,
                path,
                Some(Bytes::from_static(b"{}")),
                None,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("requires HTTPS"));
        }
        assert!(management_base("http://127.0.0.1:8080").is_ok());
    }

    #[test]
    fn a_concurrent_login_waits_for_the_session_write_lock_and_survives_stale_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let files = std::sync::Arc::new(SessionFiles::new(dir.path()));
        let old = session(&format!("https://{}.example.invalid", uuid::Uuid::new_v4()));
        files.save(&old).unwrap();
        let mut replacement = old.clone();
        replacement.token = "replacement".into();
        let lock = lock_in(&files.dir, "files.lock").unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn({
            let files = files.clone();
            move || {
                started_tx.send(()).unwrap();
                files.save(&replacement).unwrap();
                done_tx.send(()).unwrap();
            }
        });
        started_rx.recv().unwrap();
        assert_eq!(
            done_rx.recv_timeout(Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        drop(lock);
        writer.join().unwrap();
        let store = SessionStore::new(Some(SessionFiles::new(dir.path())));
        // An offline keychain leaves its copy unconfirmed, even when the file
        // now belongs to another login. Neither outcome removes the replacement.
        match store.forget(&old) {
            Ok(removed) => assert!(!removed),
            Err(error) => assert!(error
                .to_string()
                .contains("keychain unavailable while removing")),
        }
        assert_eq!(
            files.load(&old.key()).unwrap().unwrap().token,
            "replacement"
        );
    }

    #[test]
    fn session_files_round_trip_one_file_per_server() {
        let dir = tempfile::tempdir().unwrap();
        let files = SessionFiles::new(dir.path().join("tokenless").join("sessions"));
        assert!(files.load("http://127.0.0.1:8080").unwrap().is_none());
        files.save(&session("http://127.0.0.1:8080")).unwrap();
        files.save(&session("https://broker.example.com")).unwrap();

        let loaded = files.load("http://127.0.0.1:8080").unwrap().unwrap();
        assert_eq!(loaded.token, "cbs_file-token");
        assert_eq!(
            files.path("http://127.0.0.1:8080"),
            dir.path()
                .join("tokenless/sessions/http___127.0.0.1_8080.json")
        );
        assert!(files.delete("http://127.0.0.1:8080").unwrap());
        assert!(!files.delete("http://127.0.0.1:8080").unwrap());
        assert!(files.load("http://127.0.0.1:8080").unwrap().is_none());
        assert!(files.load("https://broker.example.com").unwrap().is_some());
    }

    #[test]
    fn a_case_insensitive_keychain_hit_must_match_the_exact_broker_and_purpose() {
        let mut saved = session("https://example.com/Team");
        saved.manage = true;
        let json = encode(&saved).unwrap();
        assert!(decode_slot("https://example.com/team#manage", &json)
            .unwrap()
            .is_none());
        assert!(decode_slot("https://example.com/Team", &json)
            .unwrap()
            .is_none());
        assert!(decode_slot(&saved.key(), &json).unwrap().is_some());
    }

    #[test]
    fn console_open_rejects_another_broker_before_a_request_can_be_sent() {
        let selected = "https://example.com/team";
        let mut wrong = session("https://example.com/Team");
        wrong.manage = true;
        wrong.expires_at = Utc::now() + chrono::TimeDelta::hours(1);
        let vault = MemoryVault::default();
        vault
            .sessions
            .lock()
            .unwrap()
            .insert(manage_key(selected), wrong.clone());
        let prompt = ExpectedPrompt("");
        assert!(matches!(
            ConsoleClient::open(&vault, selected, &prompt),
            Err(LauncherError::NotSignedIn { .. })
        ));
        let launch = SavedSession {
            server: selected.into(),
            manage: false,
            ..wrong
        };
        vault.save(&launch).unwrap();
        let client = ConsoleClient::open(&vault, selected, &prompt).unwrap();
        assert_eq!(client.session().server, selected);
        assert!(!client.session().manage);
    }

    #[test]
    fn a_session_file_is_never_read_for_another_server() {
        let dir = tempfile::tempdir().unwrap();
        let files = SessionFiles::new(dir.path());
        files.save(&session("http://a:1")).unwrap();
        // Same file name, different server.
        assert_eq!(files.path("http://a:1"), files.path("http://a_1"));
        assert!(files.load("http://a_1").unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn session_files_are_readable_only_by_their_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let files = SessionFiles::new(dir.path().join("sessions"));
        let path = files.path("http://a");
        // A leftover temporary file anyone can read does not lend its mode.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, "stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        files.save(&session("http://a")).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert!(!tmp.exists());

        let fresh = SessionFiles::new(dir.path().join("new"));
        fresh.save(&session("http://a")).unwrap();
        assert_eq!(mode(&dir.path().join("new")), 0o700);
    }

    #[test]
    fn without_a_home_the_store_says_what_to_do() {
        let store = SessionStore::new(None);
        let err = store
            .files(
                "http://a",
                keyring::Error::PlatformFailure("blocked".into()),
            )
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("TOKENLESS_API_KEY"), "{err}");
    }
}

#[cfg(test)]
mod api_path_tests {
    use super::validate_api_path;

    #[test]
    fn accepts_api_paths_and_queries_only_inside_the_broker() {
        for path in ["/auth/me", "/vaults?page_size=1", "/templates/a%20b/1"] {
            assert!(validate_api_path(path).is_ok(), "{path}");
        }
        for path in [
            "https://example.test",
            "//example.test",
            "/../outside",
            "/%2e%2e/outside",
            "/vaults#fragment",
            "/vaults\\other",
            "/vaults\n",
        ] {
            assert!(validate_api_path(path).is_err(), "{path:?}");
        }
    }
}
