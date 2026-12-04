//! Coordination between helper processes of one user.
//!
//! Docker starts one helper process per credential request, so parallel pulls
//! run several at once. Without coordination each would refresh the token or
//! open its own IBM Cloud sign-in, and their writes to the credential store
//! would interleave. Two files in a per-user directory prevent that:
//!
//! - `token.lock`: an OS file lock held while a process reads the stored
//!   token and refreshes it or signs in. The OS releases it when the process
//!   ends, also when it is killed.
//! - `sign-in.json` (guarded by `sign-in.lock`): the sign-in that the lock
//!   holder is waiting for in the browser: its local port, when it started and
//!   when its page was last opened. A waiting process opens that page again,
//!   so a closed or hidden tab comes back, instead of starting a second
//!   sign-in.

use crate::error::{CredentialError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, warn};

/// The sign-in that the lock holder waits for in the browser.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignInStatus {
    pub pid: u32,
    /// Port of its local server: `http://localhost:<port>/sign-in` opens it.
    pub port: u16,
    pub started_at: DateTime<Utc>,
    /// When its page was last opened, by the holder or a waiting process.
    pub opened_at: DateTime<Utc>,
}

impl SignInStatus {
    /// True when a waiting process should open the page again: the sign-in
    /// has been running for a while (a burst of parallel pulls opens no extra
    /// tab) and nobody opened it recently.
    pub fn reopen_due(&self, now: DateTime<Utc>, after: Duration) -> bool {
        let after = chrono::Duration::from_std(after).unwrap_or(chrono::Duration::MAX);
        now - self.started_at >= after && now - self.opened_at >= after
    }
}

/// The per-user directory holding the lock and status files.
pub struct StateDir {
    path: PathBuf,
}

impl StateDir {
    /// `DOCKER_CREDENTIAL_ICR_STATE_DIR`, else a per-user directory: never a
    /// directory shared between users, where another user could hold the lock.
    pub fn for_user() -> Result<Self> {
        let path = match std::env::var_os("DOCKER_CREDENTIAL_ICR_STATE_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => default_dir()?.join("docker-credential-icr"),
        };
        Self::at(path)
    }

    pub fn at(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        create_private_dir(&path)?;
        Ok(Self { path })
    }

    /// Takes the token lock unless another process holds it. A sign-in status
    /// left behind by a process that ended without cleaning up is removed.
    pub fn try_lock(&self) -> Result<Option<TokenLock>> {
        let file = open_private(&self.path.join("token.lock"))?;
        match file.try_lock() {
            Ok(()) => {
                let lock = TokenLock {
                    _file: file,
                    status: self.path.join("sign-in.json"),
                    status_lock: self.path.join("sign-in.lock"),
                };
                lock.clear_status();
                Ok(Some(lock))
            }
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(lock_error(e)),
        }
    }

    /// The sign-in the lock holder waits for, if any.
    pub fn sign_in(&self) -> Result<Option<SignInStatus>> {
        let _guard = self.status_guard()?;
        Ok(read_status(&self.path.join("sign-in.json")))
    }

    /// For a waiting process: the port of the running sign-in when its page
    /// is due to be opened again (see `SignInStatus::reopen_due`). Records the
    /// opening, so parallel waiters open it once.
    pub fn take_reopen(&self, now: DateTime<Utc>, after: Duration) -> Result<Option<u16>> {
        let _guard = self.status_guard()?;
        let path = self.path.join("sign-in.json");
        match read_status(&path) {
            Some(mut status) if status.reopen_due(now, after) => {
                status.opened_at = now;
                write_status(&path, &status)?;
                Ok(Some(status.port))
            }
            _ => Ok(None),
        }
    }

    fn status_guard(&self) -> Result<File> {
        let file = open_private(&self.path.join("sign-in.lock"))?;
        file.lock().map_err(lock_error)?;
        Ok(file)
    }
}

/// Held while reading, refreshing or signing in. Released on drop (or by the
/// OS when the process ends).
pub struct TokenLock {
    _file: File,
    status: PathBuf,
    status_lock: PathBuf,
}

impl TokenLock {
    /// Records the sign-in waiting in the browser; cleared when the returned
    /// guard is dropped.
    pub fn sign_in_started(&self, port: u16, now: DateTime<Utc>) -> Result<SignInGuard<'_>> {
        let status = SignInStatus {
            pid: std::process::id(),
            port,
            started_at: now,
            opened_at: now,
        };
        let guard = open_private(&self.status_lock)?;
        guard.lock().map_err(lock_error)?;
        write_status(&self.status, &status)?;
        Ok(SignInGuard { lock: self })
    }

    fn clear_status(&self) {
        let Ok(guard) = open_private(&self.status_lock) else {
            return;
        };
        if guard.lock().is_err() {
            return;
        }
        match fs::remove_file(&self.status) {
            Ok(()) => debug!("Removed sign-in status"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => warn!("Failed to remove sign-in status: {}", e),
        }
    }
}

/// Clears the sign-in status when the sign-in ends, however it ends.
pub struct SignInGuard<'a> {
    lock: &'a TokenLock,
}

impl Drop for SignInGuard<'_> {
    fn drop(&mut self) {
        self.lock.clear_status();
    }
}

fn read_status(path: &Path) -> Option<SignInStatus> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_status(path: &Path, status: &SignInStatus) -> Result<()> {
    let json = serde_json::to_string(status)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    set_private_mode(&mut options);
    std::io::Write::write_all(&mut options.open(path)?, json.as_bytes())?;
    Ok(())
}

fn open_private(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    set_private_mode(&mut options);
    Ok(options.open(path)?)
}

fn lock_error(e: std::io::Error) -> CredentialError {
    CredentialError::TokenStoreError(format!("Failed to lock: {}", e))
}

#[cfg(unix)]
fn set_private_mode(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn set_private_mode(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    Ok(())
}

/// Linux: `$XDG_RUNTIME_DIR` (private to the user), else the cache directory.
/// macOS: `~/Library/Caches`. Windows: `%LOCALAPPDATA%`.
fn default_dir() -> Result<PathBuf> {
    let env = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = || env("HOME");
    let dir = if cfg!(windows) {
        env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        home().map(|h| h.join("Library").join("Caches"))
    } else {
        env("XDG_RUNTIME_DIR")
            .or_else(|| env("XDG_CACHE_HOME"))
            .or_else(|| home().map(|h| h.join(".cache")))
    };
    dir.ok_or_else(|| {
        CredentialError::TokenStoreError("No per-user directory for the lock file".to_string())
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh state directory under the system temp dir, removed on drop.
    pub(crate) struct TempState {
        pub path: PathBuf,
    }

    impl TempState {
        pub(crate) fn new() -> Self {
            static COUNT: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "docker-credential-icr-test-{}-{}",
                std::process::id(),
                COUNT.fetch_add(1, Ordering::SeqCst)
            ));
            Self { path }
        }

        pub(crate) fn dir(&self) -> StateDir {
            StateDir::at(&self.path).unwrap()
        }
    }

    impl Drop for TempState {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_one_lock_holder_at_a_time() {
        let temp = TempState::new();
        let (a, b) = (temp.dir(), temp.dir());
        let lock = a.try_lock().unwrap().expect("free");
        assert!(b.try_lock().unwrap().is_none());
        drop(lock);
        assert!(b.try_lock().unwrap().is_some());
    }

    #[test]
    fn test_sign_in_status_lives_as_long_as_the_sign_in() {
        let temp = TempState::new();
        let dir = temp.dir();
        let lock = dir.try_lock().unwrap().unwrap();
        let now = Utc::now();
        let guard = lock.sign_in_started(4711, now).unwrap();
        assert_eq!(dir.sign_in().unwrap().map(|s| s.port), Some(4711));
        drop(guard);
        assert_eq!(dir.sign_in().unwrap(), None);
    }

    #[test]
    fn test_a_new_lock_holder_removes_a_stale_status() {
        let temp = TempState::new();
        let dir = temp.dir();
        let lock = dir.try_lock().unwrap().unwrap();
        // A process killed during its sign-in leaves the status behind.
        std::mem::forget(lock.sign_in_started(4711, Utc::now()).unwrap());
        drop(lock);
        let _next = dir.try_lock().unwrap().unwrap();
        assert_eq!(dir.sign_in().unwrap(), None);
    }

    #[test]
    fn test_reopens_once_per_interval_after_a_while() {
        let temp = TempState::new();
        let dir = temp.dir();
        let lock = dir.try_lock().unwrap().unwrap();
        let start = Utc::now();
        let _guard = lock.sign_in_started(4711, start).unwrap();
        let after = Duration::from_secs(15);
        let at = |s: i64| start + chrono::Duration::seconds(s);
        // Parallel pulls right after the start open no extra tab.
        assert_eq!(dir.take_reopen(at(1), after).unwrap(), None);
        assert_eq!(dir.take_reopen(at(16), after).unwrap(), Some(4711));
        assert_eq!(dir.take_reopen(at(17), after).unwrap(), None);
        assert_eq!(dir.take_reopen(at(31), after).unwrap(), Some(4711));
    }
}
