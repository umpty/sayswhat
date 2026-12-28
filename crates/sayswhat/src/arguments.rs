//! The options, which are also the help and the completions.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use sayswhat_core::filter;

const CODES: &str = "\
exit codes: 0 done, 1 failed, 2 wrong usage, 130 stopped with Ctrl+C
  run and browser end with the code of the program they started, and with 1 when --expect or
  --refuse is not met, or when a file could not be written

example: sayswhat run --har orders.har -- npm test";

#[derive(Debug, Parser)]
#[command(name = "sayswhat", version, about, after_help = CODES, max_term_width = 100, arg_required_else_help = false)]
pub(crate) struct Arguments {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Start a program and show what it sends. Changes nothing on this machine
    Run(Run),
    /// Start Chrome, Chromium, Edge or Brave with an empty profile and show what it sends
    Browser(Browser),
    /// Listen as a proxy for programs and devices that are set to it
    Proxy(Proxy),
    /// Show what is in a HAR file, or write it again without its secrets
    Read(Read),
    /// The certificate authority for `sayswhat proxy`
    #[command(subcommand)]
    Ca(Ca),
    /// Put the proxy setting of the system back, when a run of `proxy --system` left it behind
    Restore,
    /// Write the completions for a shell
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Args)]
pub(crate) struct Run {
    #[command(flatten)]
    pub(crate) watch: Watch,
    #[command(flatten)]
    pub(crate) output: Output,
    /// Fail unless a request fits these words, as in --filter. May be given more than once
    #[arg(long, value_name = "WORDS", allow_hyphen_values = true)]
    pub(crate) expect: Vec<String>,
    /// Fail when a request fits these words. May be given more than once
    #[arg(long, value_name = "WORDS", allow_hyphen_values = true)]
    pub(crate) refuse: Vec<String>,
    /// The program and its arguments
    #[arg(last = true, required = true, value_name = "COMMAND")]
    pub(crate) command: Vec<OsString>,
}

#[derive(Debug, Args)]
pub(crate) struct Browser {
    #[command(flatten)]
    pub(crate) watch: Watch,
    #[command(flatten)]
    pub(crate) output: Output,
    /// The browser to start, when it is not the first one found
    #[arg(long, value_name = "FILE")]
    pub(crate) program: Option<PathBuf>,
    /// The page to open
    pub(crate) url: Option<String>,
    /// More arguments for the browser
    #[arg(last = true, value_name = "ARGUMENT")]
    pub(crate) more: Vec<OsString>,
}

#[derive(Debug, Args)]
pub(crate) struct Proxy {
    #[command(flatten)]
    pub(crate) watch: Watch,
    #[command(flatten)]
    pub(crate) output: Output,
    /// Set the system to this proxy until it ends, on macOS, Windows and GNOME
    #[arg(long)]
    pub(crate) system: bool,
    /// The port to listen on, or 0 for any that is free
    #[arg(long, default_value_t = 8899)]
    pub(crate) port: u16,
    /// Listen on this address of the network too. Only the devices of --device can use it
    #[arg(long, value_name = "ADDRESS")]
    pub(crate) network: Option<IpAddr>,
    /// Let in a device of the network. May be given more than once
    #[arg(long, value_name = "ADDRESS", requires = "network")]
    pub(crate) device: Vec<IpAddr>,
}

#[derive(Debug, Args)]
pub(crate) struct Read {
    /// The HAR file
    pub(crate) file: PathBuf,
    #[command(flatten)]
    pub(crate) output: Output,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Ca {
    /// Make the certificate and its key, readable by you only
    Make {
        /// Make it worthless for every other host. May be given more than once
        #[arg(long, value_name = "HOST")]
        only: Vec<String>,
    },
    /// Show what there is
    Show,
    /// Make this system trust the certificate
    Trust,
    /// Take the certificate off the list of this system
    Untrust,
    /// Write the certificate without its key, as PEM
    Export {
        /// The file, or - for the output
        file: PathBuf,
    },
    /// Take the certificate off the list of this system, and remove it and its key
    Remove,
}

#[derive(Debug, Args)]
pub(crate) struct Watch {
    /// Follow the rules in this file
    #[arg(long, value_name = "FILE")]
    pub(crate) rules: Option<PathBuf>,
    /// Look only into the traffic of this host, where * stands for anything. May be given more than once
    #[arg(long, value_name = "HOST")]
    pub(crate) only: Vec<String>,
    /// Let the traffic of this host go by unseen. May be given more than once
    #[arg(long, value_name = "HOST")]
    pub(crate) skip: Vec<String>,
    /// Trust the certificates of servers in this PEM file too
    #[arg(long, value_name = "FILE")]
    pub(crate) trust: Vec<PathBuf>,
    /// Keep this much of a body
    #[arg(long, value_name = "SIZE", default_value = "32m", value_parser = size)]
    pub(crate) keep_body: u64,
    /// Keep this much of everything, and forget the oldest first
    #[arg(long, value_name = "SIZE", default_value = "2g", value_parser = size)]
    pub(crate) keep: u64,
}

#[derive(Debug, Args)]
pub(crate) struct Output {
    /// Write the requests to a HAR file at the end, without passwords, tokens and cookies
    #[arg(long, value_name = "FILE")]
    pub(crate) har: Option<PathBuf>,
    /// Write one JSON object per request to a file, or to the output for -
    #[arg(long, value_name = "FILE")]
    pub(crate) json: Option<PathBuf>,
    /// Leave passwords, tokens and cookies in. The name of a file has to contain "secrets" then
    #[arg(long)]
    pub(crate) with_secrets: bool,
    /// Only requests that fit, such as "host:api status:4xx"
    #[arg(
        long,
        value_name = "WORDS",
        default_value = "",
        allow_hyphen_values = true
    )]
    pub(crate) filter: String,
    /// Print errors only
    #[arg(long, short)]
    pub(crate) quiet: bool,
}

fn size(text: &str) -> Result<u64, String> {
    filter::size(text).ok_or_else(|| "not a size such as 500k, 32m or 2g".to_owned())
}
