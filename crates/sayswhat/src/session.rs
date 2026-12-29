//! A proxy with its output: lines while it runs, and files at the end.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sayswhat_core::authority::{Authority, private_directory};
use sayswhat_core::filter::Filter;
use sayswhat_core::har::{self, Secrets, Written};
use sayswhat_core::places::Places;
use sayswhat_core::proxy::{Engine, Options, Scope};
use sayswhat_core::rules::Rules;
use sayswhat_core::summary::Line;
use sayswhat_core::text::visible;
use sayswhat_core::traffic::{Kind, Limits, Traffic};
use sayswhat_core::upstream::read_certificates;

use crate::arguments::{Output, Watch};
use crate::{Failure, note};

pub(crate) async fn start(
    port: u16,
    authority: Authority,
    watch: &Watch,
) -> Result<Engine, Failure> {
    let storage = Places::of_user().map_err(Failure::new)?.cache;
    private_directory(&storage).map_err(|error| Failure::at(&storage, &error))?;
    let mut trust = Vec::new();
    for file in &watch.trust {
        trust.extend(read_certificates(file).map_err(Failure::new)?);
    }
    let options = Options {
        storage,
        limits: Limits {
            body: watch.keep_body,
            total: watch.keep,
            ..Limits::default()
        },
        scope: Scope {
            only: watch.only.clone(),
            skip: watch.skip.clone(),
        },
        trust,
    };
    let rules = match &watch.rules {
        Some(file) => Rules::load(file).map_err(Failure::new)?,
        None => Rules::default(),
    };
    if rules.needs_a_person() {
        return Err(Failure::new(
            "a rule holds messages, and only the window can let them go",
        ));
    }
    let engine = Engine::start(port, authority, options)
        .await
        .map_err(Failure::new)?;
    engine.set_rules(rules);
    Ok(engine)
}

/// Where the lines go.
enum Lines {
    None,
    Text,
    Json(Box<dyn Write + Send>),
}

pub(crate) struct Printer {
    lines: Lines,
    on_output: bool,
    filter: Filter,
    secrets: Secrets,
    har: Option<std::path::PathBuf>,
    quiet: bool,
    next: u64,
    waiting: BTreeSet<u64>,
    shown: usize,
}

impl Printer {
    /// `on_output` says whether lines for people belong to the output, or beside that of a program.
    pub(crate) fn new(output: &Output, on_output: bool) -> Result<Self, Failure> {
        let filter = Filter::new(&output.filter).map_err(|error| Failure::usage(&error))?;
        let secrets = if output.with_secrets {
            Secrets::Keep
        } else {
            Secrets::Hide
        };
        let files = [&output.har, &output.json].into_iter().flatten();
        for file in files.filter(|file| output.with_secrets && *file != Path::new("-")) {
            if let Some(better) = har::name_with_secrets(file) {
                return Err(Failure::usage(&har::HarError::Name(better)));
            }
        }
        let lines = match &output.json {
            Some(path) if path == Path::new("-") => Lines::Json(Box::new(io::stdout())),
            Some(path) => Lines::Json(Box::new(create(path)?)),
            None if output.quiet => Lines::None,
            None => Lines::Text,
        };
        Ok(Self {
            lines,
            on_output,
            filter,
            secrets,
            har: output.har.clone(),
            quiet: output.quiet,
            next: 1,
            waiting: BTreeSet::new(),
            shown: 0,
        })
    }

    /// Prints every exchange that ended since the last time, or all of them at the end.
    pub(crate) fn print(&mut self, traffic: &Traffic, all: bool) -> io::Result<()> {
        let mut ready = Vec::new();
        let mut still = BTreeSet::new();
        for id in &self.waiting {
            if let Some(row) = traffic.get(*id) {
                if all || !row.is_open() {
                    ready.push(row);
                } else {
                    still.insert(*id);
                }
            }
        }
        traffic.visit_from(self.next, |row| {
            self.next = row.id + 1;
            if all || !row.is_open() {
                ready.push(row.clone());
            } else {
                still.insert(row.id);
            }
        });
        self.waiting = still;
        for row in ready {
            if !self.filter.fits(&row)
                || self.filter.reads() && !self.filter.fits_stored(&row, traffic)
            {
                continue;
            }
            self.shown += 1;
            let line = Line::new(&row, self.secrets == Secrets::Keep);
            match &mut self.lines {
                Lines::None => {}
                Lines::Text if self.on_output => writeln!(io::stdout().lock(), "{}", line.text())?,
                Lines::Text => _ = writeln!(io::stderr().lock(), "{}", line.text()),
                Lines::Json(out) => {
                    serde_json::to_writer(&mut *out, &line)?;
                    out.write_all(b"\n")?;
                    out.flush()?;
                }
            }
        }
        Ok(())
    }

    /// Prints until the proxy is gone or the output is closed.
    pub(crate) async fn follow(&mut self, engine: &Engine) -> io::Result<()> {
        let mut changes = engine.traffic().watch();
        // A request that ended before this started is news too.
        changes.mark_changed();
        while changes.changed().await.is_ok() {
            changes.borrow_and_update();
            self.print(engine.traffic(), false)?;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    /// Prints the rest, writes the file, and says what is not in it.
    pub(crate) fn finish(&mut self, traffic: &Arc<Traffic>) -> Result<(), Failure> {
        self.print(traffic, true).or_else(closed)?;
        let counts = traffic.counts();
        if let Some(problem) = &counts.problem {
            note(problem);
        }
        if counts.dropped > 0 {
            note(&format!(
                "{} older requests were forgotten, because the list was full",
                counts.dropped
            ));
        }
        let Some(path) = &self.har else {
            return Ok(());
        };
        let wanted = |row: &sayswhat_core::traffic::Exchange| self.filter.fits(row);
        let written = if self.filter.reads() {
            let mut fitting = BTreeSet::new();
            let mut ids = Vec::new();
            traffic.visit(|row| ids.push(row.id));
            for id in ids {
                if traffic.get(id).is_some_and(|row| {
                    self.filter.fits(&row) && self.filter.fits_stored(&row, traffic)
                }) {
                    fitting.insert(id);
                }
            }
            har::write_file(
                traffic,
                &|row| fitting.contains(&row.id),
                path,
                self.secrets,
            )
        } else {
            har::write_file(traffic, &wanted, path, self.secrets)
        };
        let written = written.map_err(Failure::new)?;
        self.report(&written, path, tunnels(traffic));
        Ok(())
    }

    fn report(&self, written: &Written, path: &Path, tunnels: usize) {
        let mut parts = vec![count(written.requests, "request")];
        if self.secrets == Secrets::Keep {
            parts.push("with every password, token and cookie".into());
        } else {
            parts.push(format!("{} hidden", count(written.hidden, "secret")));
        }
        let lacks = [
            (
                written.left_out,
                "left out, where secrets cannot be searched for",
            ),
            (written.cut, "not whole"),
        ];
        for (number, why) in lacks {
            if number > 0 {
                parts.push(format!("{} {why}", count(number, "body")));
            }
        }
        if tunnels > 0 {
            parts.push(format!(
                "{} not in it, because nobody looked inside",
                count(tunnels, "tunnel")
            ));
        }
        if !self.quiet || written.left_out + written.cut + tunnels > 0 {
            note(&format!(
                "{}: {}",
                visible(&path.display().to_string()),
                parts.join(", ")
            ));
        }
    }

    pub(crate) fn seen(&self) -> usize {
        self.shown
    }
}

fn tunnels(traffic: &Traffic) -> usize {
    let mut number = 0;
    traffic.visit(|row| number += usize::from(row.kind == Kind::Tunnel));
    number
}

fn count(number: usize, name: &str) -> String {
    match (number, name) {
        (1, name) => format!("1 {name}"),
        (number, "body") => format!("{number} bodies"),
        (number, name) => format!("{number} {name}s"),
    }
}

/// Makes a file that only its owner can read.
pub(crate) fn create(path: &Path) -> Result<File, Failure> {
    let mut options = File::options();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let at = |error| Failure::at(path, &error);
    let file = options.open(path).map_err(at)?;
    // A file that was there keeps the rights it had, and others may have had some.
    #[cfg(unix)]
    if file.metadata().map_err(at)?.is_file() {
        let own = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        file.set_permissions(own).map_err(at)?;
    }
    Ok(file)
}

/// A closed output is the end of the output, and no fault.
pub(crate) fn closed(error: io::Error) -> Result<(), Failure> {
    if error.kind() == io::ErrorKind::BrokenPipe {
        Ok(())
    } else {
        Err(Failure::new(error))
    }
}
