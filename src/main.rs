use clap::{Arg, ArgAction, Command};
use docker_credential_icr::credential::{CheckResult, handle_check, handle_get};
use std::future::Future;
use std::process;
use tokio::signal;
use tracing::{debug, error, info};
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

fn build_cli() -> Command {
    Command::new("docker-credential-icr")
        .about("Docker credential helper for IBM Cloud Container Registry")
        .version(env!("CARGO_PKG_VERSION"))
        .long_about("A Docker credential helper that uses OAuth2 web flow to authenticate with IBM Cloud Container Registry (ICR).\n\n\
                     'get' uses the token stored in the system's credential store and refreshes it when needed. \
                     Without a valid one, it opens the IBM Cloud sign-in in the browser. \
                     Parallel requests share one sign-in: while it waits in the browser, \
                     the others wait for it and open its page again if it is not finished after a while.")
        .subcommand(
            Command::new("get")
                .about("Get credentials for a registry server (read from stdin); may open the IBM Cloud sign-in")
                .arg(
                    Arg::new("show")
                        .long("show")
                        .action(ArgAction::SetTrue)
                        .help("If another 'get' waits for the sign-in in the browser, open its page again right away"),
                ),
        )
        .subcommand(
            Command::new("check")
                .about("Check the sign-in for a registry server (read from stdin) without opening the IBM Cloud sign-in")
                .long_about("Checks the sign-in for a registry server (read from stdin) like 'get', but never opens the IBM Cloud sign-in.\n\n\
                             Signed in (stored or refreshed token): prints {\"ServerURL\", \"Email\", \"Name\"} and exits with 0. \
                             The token itself is never printed.\n\
                             Sign-in needed: exits with 3.\n\
                             A sign-in is waiting in the browser (started by another 'get'): exits with 4.\n\
                             Any other problem (for example offline): prints it and exits with 1.")
        )
}

/// Exit code of 'check' when 'get' would open the IBM Cloud sign-in.
const EXIT_SIGN_IN_NEEDED: i32 = 3;
/// Exit code of 'check' while another 'get' waits for the sign-in in the browser.
const EXIT_SIGN_IN_IN_PROGRESS: i32 = 4;

/// Runs a command; Ctrl+C ends the process. Errors exit with 1.
async fn run<T>(command: impl Future<Output = docker_credential_icr::error::Result<T>>) -> T {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };
    let result = tokio::select! {
        result = command => result,
        _ = ctrl_c => {
            debug!("Received interrupt signal, exiting gracefully");
            process::exit(0);
        }
    };
    match result {
        Ok(value) => value,
        Err(e) => {
            error!("Error: {}", e);
            eprintln!("{}", e);
            process::exit(1);
        }
    }
}

#[tokio::main]
async fn main() {
    // Initialize logging (controlled by DOCKER_CREDENTIAL_ICR_LOG environment variable)
    init_logging();

    // Parse command line arguments
    let matches = build_cli().get_matches();

    // Check which subcommand was used
    match matches.subcommand() {
        Some(("get", args)) => {
            info!("Executing 'get' command");
            run(handle_get(args.get_flag("show"))).await;
        }
        Some(("check", _)) => {
            info!("Executing 'check' command");
            match run(handle_check()).await {
                CheckResult::SignedIn(account) => {
                    println!(
                        "{}",
                        serde_json::to_string(&account).expect("account serializes")
                    );
                }
                CheckResult::SignInNeeded => {
                    eprintln!("Not signed in: 'get' opens the IBM Cloud sign-in.");
                    process::exit(EXIT_SIGN_IN_NEEDED);
                }
                CheckResult::SignInInProgress => {
                    eprintln!(
                        "An IBM Cloud sign-in is waiting in your browser: 'get' opens it again."
                    );
                    process::exit(EXIT_SIGN_IN_IN_PROGRESS);
                }
            }
        }
        _ => {
            eprintln!("Error: No command specified");
            eprintln!();
            eprintln!(
                "This is a Docker credential helper. It should be called by Docker, not directly."
            );
            eprintln!("To use it, configure Docker to use this helper in ~/.docker/config.json:");
            eprintln!();
            eprintln!(r#"  {{"#);
            eprintln!(r#"    "credHelpers": {{"#);
            eprintln!(r#"      "icr.io": "icr","#);
            eprintln!(r#"      "us.icr.io": "icr""#);
            eprintln!(r#"    }}"#);
            eprintln!(r#"  }}"#);
            eprintln!();
            eprintln!("Available commands: get, check");
            eprintln!();
            eprintln!("Set DOCKER_CREDENTIAL_ICR_LOG environment variable to control logging:");
            eprintln!("  off, error, warn, info, debug, or trace");
            process::exit(1);
        }
    }
}

/// Initialize logging based on DOCKER_CREDENTIAL_ICR_LOG environment variable
/// Defaults to "error" if not set
fn init_logging() {
    let filter = EnvFilter::try_from_env("DOCKER_CREDENTIAL_ICR_LOG")
        .unwrap_or_else(|_| EnvFilter::new("docker_credential_icr=error"));

    tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_writer(std::io::stderr))
        .init();
}
