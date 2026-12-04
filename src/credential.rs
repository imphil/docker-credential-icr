use crate::coordination::StateDir;
use crate::error::{CredentialError, Result};
use crate::obtain::{IamSignIn, Mode, Obtained, Timing, obtain};
use crate::token_store::TokenStore;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use tracing::{debug, info};

/// Docker credential helper response format
#[derive(Debug, Serialize)]
pub struct Credentials {
    #[serde(rename = "ServerURL")]
    pub server_url: String,
    #[serde(rename = "Username")]
    pub username: String,
    #[serde(rename = "Secret")]
    pub secret: String,
}

/// What the 'check' command prints: the signed-in account, never the token.
#[derive(Debug, Serialize, PartialEq)]
pub struct Account {
    #[serde(rename = "ServerURL")]
    pub server_url: String,
    #[serde(rename = "Email", skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(rename = "Name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The outcome of the 'check' command.
#[derive(Debug, PartialEq)]
pub enum CheckResult {
    /// A stored token is valid (or was refreshed).
    SignedIn(Account),
    /// No valid token: 'get' would open the IBM Cloud sign-in.
    SignInNeeded,
    /// Another helper process waits for the IBM Cloud sign-in in the browser;
    /// 'get' opens it again.
    SignInInProgress,
}

/// Handle the 'check' command: like 'get' (stored token, refreshed when
/// needed), but never opens the IBM Cloud sign-in and never prints the token.
pub async fn handle_check() -> Result<CheckResult> {
    info!("Handling 'check' command");
    let server_url = read_registry()?;
    let store = TokenStore::new(store_key(&server_url).to_string());
    let dir = StateDir::for_user()?;
    let timing = Timing::default();
    Ok(
        match obtain(&dir, &store, &IamSignIn, Mode::Check, &timing).await? {
            Obtained::Token(token) => {
                let (email, name) = account_from_token(&token);
                CheckResult::SignedIn(Account {
                    server_url,
                    email,
                    name,
                })
            }
            Obtained::SignInNeeded => CheckResult::SignInNeeded,
            Obtained::SignInInProgress => CheckResult::SignInInProgress,
        },
    )
}

/// Handle the 'get' command - retrieve credentials for a server. With
/// `show`, a sign-in another process waits for is opened again right away.
pub async fn handle_get(show: bool) -> Result<()> {
    info!("Handling 'get' command");
    let server_url = read_registry()?;
    let store = TokenStore::new(store_key(&server_url).to_string());
    let dir = StateDir::for_user()?;
    let timing = Timing::default();
    let mode = if show { Mode::Show } else { Mode::Get };
    let access_token = match obtain(&dir, &store, &IamSignIn, mode, &timing).await? {
        Obtained::Token(token) => token,
        other => {
            return Err(CredentialError::AuthenticationError(format!(
                "Unexpected result: {:?}",
                other
            )));
        }
    };

    // Write credentials to stdout as JSON
    write_credentials_to_stdout(&Credentials {
        server_url,
        username: "iambearer".to_string(),
        secret: access_token,
    })?;

    info!("Successfully provided credentials");
    Ok(())
}

/// The account in an IAM access token (a JWT): its `email` and `name`
/// claims. The token is not verified; this is only shown to the user.
pub fn account_from_token(token: &str) -> (Option<String>, Option<String>) {
    #[derive(Deserialize)]
    struct Claims {
        email: Option<String>,
        name: Option<String>,
    }
    let claims = token
        .split('.')
        .nth(1)
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok())
        .and_then(|json| serde_json::from_slice::<Claims>(&json).ok());
    match claims {
        Some(c) => (
            c.email.filter(|s| !s.is_empty()),
            c.name.filter(|s| !s.is_empty()),
        ),
        None => (None, None),
    }
}

/// The key the token is stored under: one IBM Cloud sign-in serves all ICR
/// registries (icr.io, us.icr.io, de.icr.io, ...), so they share one.
pub fn store_key(_server_url: &str) -> &'static str {
    "icr.io"
}

/// Read the registry from stdin and check that it is an ICR registry.
fn read_registry() -> Result<String> {
    let server_url = read_server_url_from_stdin()?;
    debug!("Server URL: {}", server_url);
    if !is_icr_registry(&server_url) {
        return Err(CredentialError::InvalidServerUrl(format!(
            "Not an IBM Cloud Container Registry: {}",
            server_url
        )));
    }
    Ok(server_url)
}

/// Read server URL from stdin
fn read_server_url_from_stdin() -> Result<String> {
    let mut buffer = String::new();
    io::stdin().read_to_string(&mut buffer)?;

    let server_url = buffer.trim().to_string();

    if server_url.is_empty() {
        return Err(CredentialError::InvalidServerUrl(
            "Empty server URL".to_string(),
        ));
    }

    Ok(server_url)
}

/// Write credentials to stdout as JSON
fn write_credentials_to_stdout(credentials: &Credentials) -> Result<()> {
    let json = serde_json::to_string(credentials)?;
    io::stdout().write_all(json.as_bytes())?;
    io::stdout().flush()?;
    Ok(())
}

/// Check if the server URL is an IBM Cloud Container Registry
fn is_icr_registry(server_url: &str) -> bool {
    let normalized = server_url
        .trim_start_matches("https://")
        .trim_start_matches("http://");

    // Check if it ends with .icr.io or is exactly icr.io
    normalized.ends_with(".icr.io") || normalized == "icr.io" || normalized.starts_with("icr.io:")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_icr_registry() {
        assert!(is_icr_registry("icr.io"));
        assert!(is_icr_registry("us.icr.io"));
        assert!(is_icr_registry("https://icr.io"));
        assert!(is_icr_registry("de.icr.io"));
        assert!(is_icr_registry("eu-central.icr.io"));

        assert!(!is_icr_registry("docker.io"));
        assert!(!is_icr_registry("gcr.io"));
        assert!(!is_icr_registry("example.com"));
    }

    fn jwt(claims: &str) -> String {
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#),
            URL_SAFE_NO_PAD.encode(claims)
        )
    }

    #[test]
    fn test_account_from_token() {
        assert_eq!(
            account_from_token(&jwt(
                r#"{"email":"dev@ibm.com","name":"Dev Eloper","exp":1}"#
            )),
            (
                Some("dev@ibm.com".to_string()),
                Some("Dev Eloper".to_string())
            )
        );
        assert_eq!(account_from_token(&jwt(r#"{"email":""}"#)), (None, None));
        assert_eq!(account_from_token("opaque"), (None, None));
        assert_eq!(account_from_token("a.!!!.c"), (None, None));
    }

    #[test]
    fn test_account_serialization_has_no_token() {
        let account = Account {
            server_url: "icr.io".to_string(),
            email: Some("dev@ibm.com".to_string()),
            name: None,
        };
        assert_eq!(
            serde_json::to_string(&account).unwrap(),
            r#"{"ServerURL":"icr.io","Email":"dev@ibm.com"}"#
        );
    }

    #[test]
    fn test_credentials_serialization() {
        let creds = Credentials {
            server_url: "icr.io".to_string(),
            username: "iambearer".to_string(),
            secret: "test_token".to_string(),
        };

        let json = serde_json::to_string(&creds).unwrap();
        // Verify correct field names in JSON (ServerURL not ServerUrl)
        assert!(
            json.contains("\"ServerURL\""),
            "JSON should contain ServerURL field"
        );
        assert!(
            json.contains("\"Username\""),
            "JSON should contain Username field"
        );
        assert!(
            json.contains("\"Secret\""),
            "JSON should contain Secret field"
        );
        assert!(
            json.contains("\"iambearer\""),
            "JSON should contain iambearer value"
        );
        assert!(
            json.contains("\"test_token\""),
            "JSON should contain test_token value"
        );
    }
}
