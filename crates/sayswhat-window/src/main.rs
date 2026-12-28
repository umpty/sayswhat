//! The window: a page in the web view of the system, and nothing it does not get from the core.

#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod answers;
mod ask;
mod shell;

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use sayswhat_core::authority::{Authority, private_directory};
use sayswhat_core::places::Places;
use sayswhat_core::proxy::{Engine, Options, Scope, StartError};
use sayswhat_core::session::Session;
use sayswhat_core::system;
use sayswhat_core::traffic::Limits;

const HELP: &str = "\
usage: sayswhat-window [--check] [--help] [--version]

Opens the window. --check starts without showing it, waits for the page and ends.

exit codes: 0 done, 1 failed, 2 wrong usage
";

const PORT: u16 = 8899;

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    // This program starts itself once more to wait for its own end, see the guard in the core.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|word| word == system::GUARD)
    {
        let state = Places::of_user().map(|places| places.state);
        let back = state.map(|state| system::guard(&state, std::io::stdin()));
        return if matches!(back, Ok(Ok(_))) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let mut check = false;
    for argument in std::env::args().skip(1) {
        let text = match argument.as_str() {
            "--check" => {
                check = true;
                continue;
            }
            "--help" | "-h" => HELP.to_owned(),
            "--version" => format!("sayswhat {}\n", env!("CARGO_PKG_VERSION")),
            // Old versions of macOS give this to an application that was double clicked.
            other if other.starts_with("-psn_") => continue,
            other => {
                _ = write!(
                    std::io::stderr(),
                    "sayswhat-window: unexpected argument {other:?}\n{HELP}"
                );
                return ExitCode::from(2);
            }
        };
        _ = std::io::stdout().write_all(text.as_bytes());
        return ExitCode::SUCCESS;
    }
    match start(check) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            _ = writeln!(std::io::stderr(), "sayswhat-window: {error}");
            if !check {
                shell::complain(&error.to_string());
            }
            ExitCode::FAILURE
        }
    }
}

fn start(check: bool) -> Result<(), Failure> {
    let clock = std::time::Instant::now();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let places = Places::of_user()?;
    private_directory(&places.cache)?;
    let session = Arc::new(runtime.block_on(engine(places))?);
    shell::run(runtime, session, check.then_some(clock))
}

async fn engine(places: Places) -> Result<Session, Failure> {
    let options = || Options {
        storage: places.cache.clone(),
        limits: Limits::default(),
        scope: Scope::default(),
        trust: Vec::new(),
    };
    // Before the proxy listens: what an earlier run left behind points at this very address.
    system::recover(&places.state)?;
    let authority = || Authority::load_or_create(&places.data);
    let engine = match Engine::start(PORT, authority()?, options()).await {
        // Another program has the port, or another window of this one.
        Err(StartError::Listen(..)) => Engine::start(0, authority()?, options()).await?,
        other => other?,
    };
    Ok(Session::new(Arc::new(engine), places)?)
}
