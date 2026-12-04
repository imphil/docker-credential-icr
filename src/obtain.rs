//! Getting a valid token: from the store, by a refresh, or by signing in,
//! coordinated with the other helper processes of the user (see
//! coordination.rs).
//!
//! 1. Wait for the token lock. Meanwhile, if the lock holder waits for a
//!    sign-in in the browser, `get` opens that page again from time to time
//!    (a closed tab comes back) and `check` answers "sign-in in progress".
//! 2. With the lock: a token another process just stored or refreshed is
//!    used as is.
//! 3. Otherwise `get` signs in, unless it waited for another process's
//!    sign-in that ended without a token: then it fails, rather than every
//!    waiting pull opening its own sign-in one after the other.

use crate::coordination::StateDir;
use crate::error::{CredentialError, Result};
use crate::oauth::{PendingSignIn, TokenResponse};
use crate::token_store::{StoredToken, TokenStore};
use chrono::Utc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// What the caller may do.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// Sign in in the browser when needed (Docker's `get`).
    Get,
    /// Like `Get`, and a sign-in another process waits for is opened again
    /// right away (`get --show`: the user asked to see it).
    Show,
    /// Never sign in (`check`).
    Check,
}

#[derive(Debug, PartialEq)]
pub enum Obtained {
    Token(String),
    /// `check` only: no valid token; `get` would sign in.
    SignInNeeded,
    /// `check` only: another process waits for a sign-in in the browser.
    SignInInProgress,
}

/// Waiting and timeouts; `Timing::default()` in production.
#[derive(Debug, Clone)]
pub struct Timing {
    pub poll: Duration,
    /// A waiting `get` opens the running sign-in again after this long, and
    /// then at most once per this interval.
    pub reopen_after: Duration,
    /// After this, a sign-in that was not finished in the browser fails.
    pub sign_in_timeout: Duration,
    /// How long `check` waits for a lock holder that is not signing in (a
    /// refresh).
    pub check_wait: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            poll: Duration::from_millis(250),
            reopen_after: Duration::from_secs(15),
            sign_in_timeout: Duration::from_secs(10 * 60),
            check_wait: Duration::from_secs(60),
        }
    }
}

impl Timing {
    /// How long `get` waits for the lock: a whole sign-in, and a bit.
    fn get_wait(&self) -> Duration {
        self.sign_in_timeout + Duration::from_secs(60)
    }
}

/// The stored token; `TokenStore` in production.
#[allow(async_fn_in_trait)]
pub trait Tokens {
    /// The stored token if valid, refreshed when needed.
    async fn valid_token(&self) -> Result<Option<String>>;
    fn store(&self, token: &StoredToken) -> Result<()>;
}

impl Tokens for TokenStore {
    async fn valid_token(&self) -> Result<Option<String>> {
        self.get_valid_token().await
    }
    fn store(&self, token: &StoredToken) -> Result<()> {
        self.store_token(token)
    }
}

/// The IBM Cloud sign-in; `IamSignIn` in production.
#[allow(async_fn_in_trait)]
pub trait SignIn {
    /// Starts the sign-in: its local server runs, the browser is not open yet.
    async fn start(&self) -> Result<PendingSignIn>;
    /// Opens the sign-in page of the sign-in whose server listens on `port`.
    fn open(&self, port: u16) -> Result<()>;
}

/// The IBM Cloud sign-in in the user's browser.
pub struct IamSignIn;

impl SignIn for IamSignIn {
    async fn start(&self) -> Result<PendingSignIn> {
        crate::oauth::start_oauth_flow().await
    }
    fn open(&self, port: u16) -> Result<()> {
        crate::oauth::open_browser(&crate::oauth::sign_in_page(port))
    }
}

pub async fn obtain<T: Tokens, S: SignIn>(
    dir: &StateDir,
    tokens: &T,
    sign_in: &S,
    mode: Mode,
    timing: &Timing,
) -> Result<Obtained> {
    let started = Instant::now();
    let mut waited_for_sign_in = false;
    let mut shown = false;
    let lock = loop {
        if let Some(lock) = dir.try_lock()? {
            break lock;
        }
        if dir.sign_in()?.is_some() {
            waited_for_sign_in = true;
            match mode {
                Mode::Check => return Ok(Obtained::SignInInProgress),
                Mode::Get | Mode::Show => {
                    let after = if mode == Mode::Show && !shown {
                        Duration::ZERO
                    } else {
                        timing.reopen_after
                    };
                    if let Some(port) = dir.take_reopen(Utc::now(), after)? {
                        shown = true;
                        info!("Another sign-in is waiting in the browser; opening it again");
                        if let Err(e) = sign_in.open(port) {
                            warn!("Failed to open the sign-in again: {}", e);
                        }
                    }
                }
            }
        }
        let limit = match mode {
            Mode::Get | Mode::Show => timing.get_wait(),
            Mode::Check => timing.check_wait,
        };
        if started.elapsed() > limit {
            return Err(CredentialError::Busy);
        }
        tokio::time::sleep(timing.poll).await;
    };

    if let Some(token) = tokens.valid_token().await? {
        return Ok(Obtained::Token(token));
    }
    match mode {
        Mode::Check => return Ok(Obtained::SignInNeeded),
        Mode::Get | Mode::Show if waited_for_sign_in => {
            return Err(CredentialError::SignInNotFinished);
        }
        Mode::Get | Mode::Show => {}
    }

    info!("No valid token found, signing in to IBM Cloud");
    let pending = sign_in.start().await?;
    let _status = lock.sign_in_started(pending.port, Utc::now())?;
    sign_in.open(pending.port)?;
    let response: TokenResponse = tokio::time::timeout(timing.sign_in_timeout, pending.done)
        .await
        .map_err(|_| CredentialError::SignInTimedOut(timing.sign_in_timeout.as_secs() / 60))??;

    let stored = StoredToken::new(
        response.access_token.clone(),
        response.refresh_token,
        response.expires_in.unwrap_or(3600),
    );
    if let Err(e) = tokens.store(&stored) {
        // Continue anyway: this request has its token.
        warn!("Failed to store token: {}", e);
    }
    Ok(Obtained::Token(response.access_token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordination::tests::TempState;
    use std::cell::{Cell, RefCell};
    use tokio::sync::oneshot;

    fn timing() -> Timing {
        Timing {
            poll: Duration::from_millis(5),
            reopen_after: Duration::from_millis(40),
            sign_in_timeout: Duration::from_secs(5),
            check_wait: Duration::from_secs(5),
        }
    }

    #[derive(Default)]
    struct FakeTokens {
        token: RefCell<Option<String>>,
    }

    impl Tokens for FakeTokens {
        async fn valid_token(&self) -> Result<Option<String>> {
            Ok(self.token.borrow().clone())
        }
        fn store(&self, token: &StoredToken) -> Result<()> {
            *self.token.borrow_mut() = Some(token.access_token.clone());
            Ok(())
        }
    }

    /// Sign-ins finish when the test sends their result.
    #[derive(Default)]
    struct FakeSignIn {
        starts: Cell<u32>,
        opened: RefCell<Vec<u16>>,
        results: RefCell<Vec<oneshot::Sender<Result<TokenResponse>>>>,
    }

    impl FakeSignIn {
        fn finish(&self, result: Result<TokenResponse>) {
            let tx = self.results.borrow_mut().remove(0);
            let _ = tx.send(result);
        }
    }

    impl SignIn for FakeSignIn {
        async fn start(&self) -> Result<PendingSignIn> {
            self.starts.set(self.starts.get() + 1);
            let (tx, rx) = oneshot::channel();
            self.results.borrow_mut().push(tx);
            Ok(PendingSignIn {
                port: 4710 + self.starts.get() as u16,
                done: Box::pin(async move {
                    rx.await
                        .unwrap_or(Err(CredentialError::ServerError("dropped".into())))
                }),
            })
        }
        fn open(&self, port: u16) -> Result<()> {
            self.opened.borrow_mut().push(port);
            Ok(())
        }
    }

    fn token(access: &str) -> TokenResponse {
        TokenResponse {
            access_token: access.to_string(),
            expires_in: Some(3600),
            refresh_token: Some("refresh".to_string()),
        }
    }

    async fn run(
        temp: &TempState,
        tokens: &FakeTokens,
        sign_in: &FakeSignIn,
        mode: Mode,
    ) -> Result<Obtained> {
        obtain(&temp.dir(), tokens, sign_in, mode, &timing()).await
    }

    async fn sleep_ms(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    #[tokio::test]
    async fn test_a_stored_token_needs_no_sign_in() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        *tokens.token.borrow_mut() = Some("stored".into());
        let sign_in = FakeSignIn::default();
        let got = run(&temp, &tokens, &sign_in, Mode::Get).await;
        assert_eq!(got.unwrap(), Obtained::Token("stored".into()));
        assert_eq!(sign_in.starts.get(), 0);
    }

    #[tokio::test]
    async fn test_parallel_gets_share_one_sign_in() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        let sign_in = FakeSignIn::default();
        let (a, b, ()) = tokio::join!(
            run(&temp, &tokens, &sign_in, Mode::Get),
            async {
                sleep_ms(10).await;
                run(&temp, &tokens, &sign_in, Mode::Get).await
            },
            async {
                sleep_ms(30).await;
                sign_in.finish(Ok(token("fresh")));
            },
        );
        assert_eq!(a.unwrap(), Obtained::Token("fresh".into()));
        assert_eq!(b.unwrap(), Obtained::Token("fresh".into()));
        assert_eq!(sign_in.starts.get(), 1);
        // The burst opened the page once: no extra tab.
        assert_eq!(*sign_in.opened.borrow(), vec![4711]);
    }

    #[tokio::test]
    async fn test_a_waiting_get_opens_the_running_sign_in_again() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        let sign_in = FakeSignIn::default();
        let (a, b, ()) = tokio::join!(
            run(&temp, &tokens, &sign_in, Mode::Get),
            async {
                // The user closed the tab and pulls again a bit later.
                sleep_ms(60).await;
                run(&temp, &tokens, &sign_in, Mode::Get).await
            },
            async {
                sleep_ms(120).await;
                sign_in.finish(Ok(token("fresh")));
            },
        );
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(sign_in.starts.get(), 1);
        let opened = sign_in.opened.borrow();
        assert!(opened.len() >= 2, "opened {:?}", opened);
        assert!(opened.iter().all(|&p| p == 4711));
    }

    #[tokio::test]
    async fn test_show_opens_the_running_sign_in_right_away() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        let sign_in = FakeSignIn::default();
        let (a, b, ()) = tokio::join!(
            run(&temp, &tokens, &sign_in, Mode::Get),
            async {
                sleep_ms(10).await;
                let opened_before = sign_in.opened.borrow().len();
                let got = run(&temp, &tokens, &sign_in, Mode::Show).await;
                (opened_before, got)
            },
            async {
                sleep_ms(30).await;
                sign_in.finish(Ok(token("fresh")));
            },
        );
        assert!(a.is_ok() && b.1.is_ok());
        // Opened by the first, then at once by Show (well before reopen_after).
        assert_eq!(b.0, 1);
        assert_eq!(*sign_in.opened.borrow(), vec![4711, 4711]);
        assert_eq!(sign_in.starts.get(), 1);
    }

    #[tokio::test]
    async fn test_waiters_do_not_start_another_sign_in_after_one_failed() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        let sign_in = FakeSignIn::default();
        let (a, b, ()) = tokio::join!(
            run(&temp, &tokens, &sign_in, Mode::Get),
            async {
                sleep_ms(10).await;
                run(&temp, &tokens, &sign_in, Mode::Get).await
            },
            async {
                sleep_ms(30).await;
                sign_in.finish(Err(CredentialError::OAuth2Error("access_denied".into())));
            },
        );
        assert!(matches!(a, Err(CredentialError::OAuth2Error(_))));
        assert!(matches!(b, Err(CredentialError::SignInNotFinished)));
        assert_eq!(sign_in.starts.get(), 1);
        // The next pull signs in again.
        let (c, ()) = tokio::join!(run(&temp, &tokens, &sign_in, Mode::Get), async {
            sleep_ms(20).await;
            sign_in.finish(Ok(token("again")));
        },);
        assert_eq!(c.unwrap(), Obtained::Token("again".into()));
        assert_eq!(sign_in.starts.get(), 2);
    }

    #[tokio::test]
    async fn test_check_never_signs_in_and_reports_a_running_sign_in() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        let sign_in = FakeSignIn::default();
        let got = run(&temp, &tokens, &sign_in, Mode::Check).await;
        assert_eq!(got.unwrap(), Obtained::SignInNeeded);
        assert_eq!(sign_in.starts.get(), 0);

        let (get, check, ()) = tokio::join!(
            run(&temp, &tokens, &sign_in, Mode::Get),
            async {
                sleep_ms(10).await;
                run(&temp, &tokens, &sign_in, Mode::Check).await
            },
            async {
                sleep_ms(30).await;
                sign_in.finish(Ok(token("fresh")));
            },
        );
        assert!(get.is_ok());
        assert_eq!(check.unwrap(), Obtained::SignInInProgress);
        assert_eq!(sign_in.starts.get(), 1);
    }

    #[tokio::test]
    async fn test_a_sign_in_not_finished_in_time_releases_the_lock() {
        let temp = TempState::new();
        let tokens = FakeTokens::default();
        let sign_in = FakeSignIn::default();
        let short = Timing {
            sign_in_timeout: Duration::from_millis(30),
            ..timing()
        };
        let got = obtain(&temp.dir(), &tokens, &sign_in, Mode::Get, &short).await;
        assert!(matches!(got, Err(CredentialError::SignInTimedOut(_))));
        let dir = temp.dir();
        assert!(dir.sign_in().unwrap().is_none());
        assert!(dir.try_lock().unwrap().is_some());
    }
}
