use crate::error::{CredentialError, Result};
use crate::oidc::{OidcConfiguration, fetch_oidc_config};
use crate::server::start_callback_server;
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use tracing::{debug, info};
use url::Url;

pub const CLIENT_ID: &str = "bx";
pub const CLIENT_SECRET: &str = "bx";

#[derive(Debug, Deserialize, Clone)]
pub struct TokenResponse {
    pub access_token: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
}

/// Perform complete OAuth2 authorization flow and return token response
/// A sign-in waiting for the user in the browser.
pub struct PendingSignIn {
    /// Port of the local server: `sign_in_page(port)` opens the sign-in.
    pub port: u16,
    /// Completes with the tokens once the user signed in.
    pub done: Pin<Box<dyn Future<Output = Result<TokenResponse>> + Send>>,
}

/// The local page that starts (or resumes) the sign-in: it redirects to the
/// IBM Cloud sign-in, and IBM Cloud redirects back to the same server.
pub fn sign_in_page(port: u16) -> String {
    format!("http://localhost:{}/sign-in", port)
}

/// Starts the OAuth2 authorization code flow: the local callback server
/// runs; the browser is not opened yet (see `open_browser`).
pub async fn start_oauth_flow() -> Result<PendingSignIn> {
    info!("Starting OAuth2 authorization flow");

    let config = fetch_oidc_config().await?;

    let state = generate_state();
    debug!("Generated state: {}", state);

    let authorization_url = Arc::new(OnceLock::new());
    let (bound_port, callback_rx) =
        start_callback_server(state.clone(), Arc::clone(&authorization_url)).await?;
    let redirect_uri = format!("http://localhost:{}/", bound_port);
    info!("Using redirect URI: {}", redirect_uri);

    let auth_url = build_authorization_url(&config, &redirect_uri, &state)?;
    debug!("Authorization URL: {}", auth_url);
    let _ = authorization_url.set(auth_url);

    let done = async move {
        let callback_result = callback_rx
            .await
            .map_err(|_| CredentialError::ServerError("Callback channel closed".to_string()))??;
        info!("Received authorization code");

        let token_response =
            exchange_code_for_token(&config, &callback_result.code, &redirect_uri).await?;
        info!("Successfully obtained access token");
        Ok(token_response)
    };
    Ok(PendingSignIn {
        port: bound_port,
        done: Box::pin(done),
    })
}

fn build_authorization_url(
    config: &OidcConfiguration,
    redirect_uri: &str,
    state: &str,
) -> Result<String> {
    let mut url = Url::parse(&config.authorization_endpoint).map_err(|e| {
        CredentialError::OAuth2Error(format!("Invalid authorization endpoint: {}", e))
    })?;

    url.query_pairs_mut()
        .append_pair("client_id", CLIENT_ID)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("state", state);

    Ok(url.to_string())
}

/// Generate a random state parameter for CSRF protection
fn generate_state() -> String {
    use rand::Rng;
    let mut rng = rand::rng();
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Open the authorization URL in the default browser
/// Opens `url` in the user's browser.
pub fn open_browser(url: &str) -> Result<()> {
    info!("Opening browser for authentication...");
    webbrowser::open(url)
        .map_err(|e| CredentialError::BrowserError(format!("Failed to open browser: {}", e)))?;
    Ok(())
}

/// Exchange authorization code for tokens
async fn exchange_code_for_token(
    config: &OidcConfiguration,
    code: &str,
    redirect_uri: &str,
) -> Result<TokenResponse> {
    info!("Exchanging authorization code for access token");
    debug!("Token endpoint: {}", config.token_endpoint);

    let client = reqwest::Client::new();

    let mut params = HashMap::new();
    params.insert("code", code);
    params.insert("grant_type", "authorization_code");
    params.insert("redirect_uri", redirect_uri);
    params.insert("client_id", CLIENT_ID);
    params.insert("client_secret", CLIENT_SECRET);

    let response = client
        .post(&config.token_endpoint)
        .form(&params)
        .send()
        .await
        .map_err(|e| CredentialError::TokenExchangeError(format!("Request failed: {}", e)))?;

    if !response.status().is_success() {
        let status = response.status();
        let error_text = response
            .text()
            .await
            .unwrap_or_else(|_| "Unknown error".to_string());
        return Err(CredentialError::TokenExchangeError(format!(
            "HTTP {}: {}",
            status, error_text
        )));
    }

    let token_response: TokenResponse = response.json().await.map_err(|e| {
        CredentialError::TokenExchangeError(format!("Failed to parse response: {}", e))
    })?;

    debug!("Successfully exchanged code for token");
    if token_response.refresh_token.is_some() {
        debug!("Received refresh token");
    }
    Ok(token_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_state() {
        let state1 = generate_state();
        let state2 = generate_state();

        assert_eq!(state1.len(), 32); // 16 bytes = 32 hex chars
        assert_ne!(state1, state2); // Should be random
    }

    #[test]
    fn test_build_authorization_url() {
        let config = OidcConfiguration {
            authorization_endpoint: "https://example.com/authorize".to_string(),
            token_endpoint: "https://example.com/token".to_string(),
            issuer: "https://example.com".to_string(),
        };

        let url = build_authorization_url(&config, "http://localhost:8080/", "test_state").unwrap();

        assert!(url.contains("client_id=bx"));
        assert!(url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A8080%2F"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("state=test_state"));
    }
}
