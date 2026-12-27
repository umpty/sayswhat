//! The command: arguments in, lines and an exit code out.

#![forbid(unsafe_code)]

mod arguments;
mod ca;
mod run;
mod session;

use std::fmt::Display;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::{CommandFactory, Parser};
use sayswhat_core::authority::Authority;
use sayswhat_core::har;
use sayswhat_core::places::Places;
use sayswhat_core::text::visible;
use sayswhat_core::traffic::{Limits, Traffic};

use arguments::{Arguments, Command, Proxy, Read};
use session::{Printer, closed, start};

/// Why it ends early, and with which code.
struct Failure {
    code: u8,
    why: String,
}

impl Failure {
    fn new(why: impl Display) -> Self {
        Self {
            code: 1,
            why: why.to_string(),
        }
    }

    fn usage(why: &dyn Display) -> Self {
        Self {
            code: 2,
            why: why.to_string(),
        }
    }

    fn at(path: &Path, error: &io::Error) -> Self {
        Self::new(format!("{}: {error}", path.display()))
    }
}

/// Writes a line for people next to the output.
fn note(text: &str) {
    _ = writeln!(io::stderr().lock(), "sayswhat: {}", visible(text));
}

fn main() -> ExitCode {
    let arguments = match Arguments::try_parse() {
        Ok(arguments) => arguments,
        Err(error) => {
            _ = error.print();
            return ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(2));
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();
    let result = match runtime {
        Ok(runtime) => {
            let result = runtime.block_on(perform(arguments.command));
            runtime.shutdown_background();
            result
        }
        Err(error) => Err(Failure::new(error)),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            note(&failure.why);
            ExitCode::from(failure.code)
        }
    }
}

async fn perform(command: Command) -> Result<u8, Failure> {
    match command {
        Command::Run(arguments) => run::run(&arguments).await,
        Command::Browser(arguments) => run::browser(&arguments).await,
        Command::Proxy(arguments) => proxy(&arguments).await,
        Command::Read(arguments) => read(&arguments),
        Command::Ca(command) => ca::perform(&command),
        Command::Completions { shell } => {
            let mut text = Vec::new();
            clap_complete::generate(shell, &mut Arguments::command(), "sayswhat", &mut text);
            io::stdout().lock().write_all(&text).or_else(closed)?;
            Ok(0)
        }
    }
}

async fn proxy(arguments: &Proxy) -> Result<u8, Failure> {
    let mut printer = Printer::new(&arguments.output, true)?;
    let data = Places::of_user().map_err(Failure::new)?.data;
    let authority = Authority::load_or_create(&data).map_err(Failure::new)?;
    let card = authority.card().map_err(Failure::new)?;
    if card.expired {
        return Err(Failure::new(
            "the certificate has expired. Remove it with `sayswhat ca remove` and start again",
        ));
    }
    let engine = start(arguments.port, authority, &arguments.watch).await?;
    note(&format!("listening on {}", engine.address()));
    if let Some(address) = arguments.network {
        let network = engine.join_network(address).await.map_err(Failure::new)?;
        for device in &arguments.device {
            engine.allow(*device, true);
        }
        note(&format!(
            "listening on {network} for {} devices",
            arguments.device.len()
        ));
    }
    let result = {
        let printing = printer.follow(&engine);
        tokio::select! {
            result = printing => result.or_else(closed).map(|()| 0),
            code = stopped() => Ok(code),
            () = strangers(&engine) => Ok(0),
        }
    };
    let code = result?;
    printer.finish(engine.traffic())?;
    Ok(code)
}

/// Names every device that asked and was not let in, once. Never ends.
async fn strangers(engine: &sayswhat_core::proxy::Engine) {
    let mut named = Vec::new();
    loop {
        for device in engine.devices() {
            if !device.allowed && !named.contains(&device.address) {
                note(&format!(
                    "{0} was turned away. Let it in with --device {0}",
                    device.address
                ));
                named.push(device.address);
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// Waits for the signal to stop, and answers its code.
#[cfg(unix)]
async fn stopped() -> u8 {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut interrupt), Ok(mut end)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = interrupt.recv() => 130,
        _ = end.recv() => 143,
    }
}

#[cfg(not(unix))]
async fn stopped() -> u8 {
    _ = tokio::signal::ctrl_c().await;
    130
}

fn read(arguments: &Read) -> Result<u8, Failure> {
    let mut printer = Printer::new(&arguments.output, true)?;
    let storage = Places::of_user().map_err(Failure::new)?.cache;
    sayswhat_core::authority::private_directory(&storage)
        .map_err(|error| Failure::at(&storage, &error))?;
    let limits = Limits {
        body: u64::MAX,
        total: u64::MAX,
        requests: usize::MAX,
    };
    let traffic = std::sync::Arc::new(Traffic::new(storage, limits));
    let loaded = har::load(&traffic, &arguments.file).map_err(Failure::new)?;
    printer.finish(&traffic)?;
    if loaded.skipped > 0 {
        return Err(Failure::new(format!(
            "{} of {} requests in the file could not be read",
            loaded.skipped,
            loaded.skipped + loaded.requests
        )));
    }
    Ok(0)
}
