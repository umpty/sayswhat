//! Starts a program that uses the proxy and trusts it, without a change to this machine.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

use sayswhat_core::authority::Authority;
use sayswhat_core::filter::Filter;
use sayswhat_core::proxy::Engine;
use sayswhat_core::traffic::Traffic;
use tempfile::TempDir;
use tokio::process::{Child, Command};

use crate::arguments::{Browser, Run};
use crate::session::{Printer, start};
use crate::{Failure, note};

/// How long requests that still run get after the program ended.
const LAST: Duration = Duration::from_secs(1);

/// Variables in which programs look for a file with certificates.
const BUNDLES: &[&str] = &[
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GIT_SSL_CAINFO",
    "PIP_CERT",
    "AWS_CA_BUNDLE",
    "CARGO_HTTP_CAINFO",
    "DENO_CERT",
    "NIX_SSL_CERT_FILE",
    "BUNDLE_SSL_CA_CERT",
    "COMPOSER_CAFILE",
];

const PROXIES: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
];

pub(crate) async fn run(arguments: &Run) -> Result<u8, Failure> {
    let wanted = checks(&arguments.expect, &arguments.refuse)?;
    let mut printer = Printer::new(&arguments.output, false)?;
    let authority = Authority::temporary().map_err(Failure::new)?;
    let files = Files::new(&authority)?;
    let engine = start(0, authority, &arguments.watch).await?;
    let (program, rest) = arguments
        .command
        .split_first()
        .ok_or_else(|| Failure::new("no program"))?;
    let mut command = Command::new(program);
    command.args(rest);
    environment(&mut command, &engine, &files);
    let code = follow(command, Path::new(program), &engine, &mut printer).await?;
    if printer.seen() == 0 && !arguments.output.quiet {
        let mut any = false;
        engine.traffic().visit(|_| any = true);
        if !any {
            note(
                "no request came through the proxy. The program may not read the proxy from its environment",
            );
        }
    }
    let met = wanted.check(engine.traffic());
    Ok(if code == 0 && !met { 1 } else { code })
}

pub(crate) async fn browser(arguments: &Browser) -> Result<u8, Failure> {
    let program = match &arguments.program {
        Some(program) => program.clone(),
        None => find().ok_or_else(|| {
            Failure::new("no Chrome, Chromium, Edge or Brave was found. Name one with --program")
        })?,
    };
    if let Some(url) = &arguments.url
        && !["http://", "https://", "about:"]
            .iter()
            .any(|scheme| url.starts_with(scheme))
    {
        return Err(Failure::usage(
            &"the page has to start with http:// or https://",
        ));
    }
    let mut printer = Printer::new(&arguments.output, false)?;
    let authority = Authority::temporary().map_err(Failure::new)?;
    let key = authority.leaf_key_hash();
    let engine = start(0, authority, &arguments.watch).await?;
    let profile = TempDir::with_prefix("sayswhat-browser-").map_err(Failure::new)?;
    let mut command = Command::new(&program);
    command
        .arg(format!("--user-data-dir={}", profile.path().display()))
        .arg(format!("--proxy-server=http://{}", engine.address()))
        // Without this, addresses of this machine would not go through the proxy.
        .arg("--proxy-bypass-list=<-loopback>")
        .arg(format!("--ignore-certificate-errors-spki-list={key}"))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
        ])
        .args(&arguments.more)
        .arg(arguments.url.as_deref().unwrap_or("about:blank"));
    let result = follow(command, &program, &engine, &mut printer).await;
    remove(profile);
    result
}

/// Removes the profile. On Windows its files are in use for a moment after the end.
fn remove(profile: TempDir) {
    let path = profile.keep();
    for _ in 0..20 {
        if std::fs::remove_dir_all(&path).is_ok() || !path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    note(&format!(
        "the empty profile could not be removed: {}",
        path.display()
    ));
}

async fn follow(
    mut command: Command,
    program: &Path,
    engine: &Engine,
    printer: &mut Printer,
) -> Result<u8, Failure> {
    let mut child = command
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| Failure::at(program, &error))?;
    let status = {
        let printing = printer.follow(engine);
        tokio::pin!(printing);
        let mut open = true;
        let waiting = wait(&mut child);
        tokio::pin!(waiting);
        loop {
            tokio::select! {
                status = &mut waiting => break status,
                // The program goes on when nobody reads the lines any more.
                _ = &mut printing, if open => open = false,
            }
        }
    };
    let status = status.map_err(Failure::new)?;
    let last = async {
        loop {
            let mut open = false;
            engine.traffic().visit(|row| open |= row.is_open());
            if !open {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    _ = tokio::time::timeout(LAST, last).await;
    printer.finish(engine.traffic())?;
    Ok(code(status))
}

/// Waits for the program. A signal is for the program, and this one ends after it.
#[cfg(unix)]
async fn wait(child: &mut Child) -> std::io::Result<ExitStatus> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut end = signal(SignalKind::terminate())?;
    let mut hang = signal(SignalKind::hangup())?;
    loop {
        let signal = tokio::select! {
            status = child.wait() => return status,
            // The terminal gave this one to the program too.
            _ = interrupt.recv() => continue,
            _ = end.recv() => rustix::process::Signal::TERM,
            _ = hang.recv() => rustix::process::Signal::HUP,
        };
        let id = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(rustix::process::Pid::from_raw);
        if let Some(id) = id {
            _ = rustix::process::kill_process(id, signal);
        }
    }
}

#[cfg(not(unix))]
async fn wait(child: &mut Child) -> std::io::Result<ExitStatus> {
    loop {
        tokio::select! {
            status = child.wait() => return status,
            _ = tokio::signal::ctrl_c() => {}
        }
    }
}

fn code(status: ExitStatus) -> u8 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return u8::try_from(128 + signal).unwrap_or(1);
    }
    let code = status.code().unwrap_or(1);
    // Windows has larger codes, and one that ends in a zero byte is not success.
    u8::try_from(code).unwrap_or(1)
}

fn environment(command: &mut Command, engine: &Engine, files: &Files) {
    let proxy = format!("http://{}", engine.address());
    for name in PROXIES {
        command.env(name, &proxy);
    }
    for name in ["no_proxy", "NO_PROXY"] {
        command.env_remove(name);
    }
    for name in BUNDLES {
        command.env(name, &files.bundle);
    }
    // A directory with certificates is read next to the file, or instead of it.
    command.env_remove("SSL_CERT_DIR");
    command.env("NODE_USE_ENV_PROXY", "1");
    // An empty part stands for the directory that PHP reads by itself.
    let mut scan = std::env::var_os("PHP_INI_SCAN_DIR").unwrap_or_default();
    scan.push(if cfg!(windows) { ";" } else { ":" });
    scan.push(&files.php);
    command.env("PHP_INI_SCAN_DIR", scan);
    // This one replaces the file of the user, so it is only for those who have none.
    let own = std::env::home_dir().is_some_and(|home| home.join(".wgetrc").exists());
    if !own && std::env::var_os("WGETRC").is_none() {
        command.env("WGETRC", &files.wget);
    }
}

/// Files that tell programs which certificates to trust. They are gone when this is dropped.
struct Files {
    _directory: TempDir,
    bundle: PathBuf,
    php: PathBuf,
    wget: PathBuf,
}

impl Files {
    fn new(authority: &Authority) -> Result<Self, Failure> {
        let directory = TempDir::with_prefix("sayswhat-run-").map_err(Failure::new)?;
        let bundle = directory.path().join("certificates.pem");
        let php = directory.path().join("php");
        let wget = directory.path().join("wgetrc");
        // The variables replace the list of the system, so its certificates have to be in the file.
        let mut text = authority.pem();
        for certificate in rustls_native_certs::load_native_certs().certs {
            text.push_str(&sayswhat_core::authority::pem(&certificate));
        }
        let shown = bundle.display();
        let ini = format!("curl.cainfo=\"{shown}\"\nopenssl.cafile=\"{shown}\"\n");
        let write = |path: &Path, text: &str| {
            std::fs::write(path, text).map_err(|error| Failure::at(path, &error))
        };
        write(&bundle, &text)?;
        std::fs::create_dir(&php).map_err(|error| Failure::at(&php, &error))?;
        write(&php.join("sayswhat.ini"), &ini)?;
        write(&wget, &format!("ca_certificate = {shown}\n"))?;
        Ok(Self {
            _directory: directory,
            bundle,
            php,
            wget,
        })
    }
}

struct Checks {
    expect: Vec<(String, Filter)>,
    refuse: Vec<(String, Filter)>,
}

fn checks(expect: &[String], refuse: &[String]) -> Result<Checks, Failure> {
    let read = |all: &[String]| -> Result<Vec<_>, Failure> {
        let one = |words: &String| Filter::new(words).map(|filter| (words.clone(), filter));
        all.iter()
            .map(one)
            .collect::<Result<_, _>>()
            .map_err(|error| Failure::usage(&error))
    };
    Ok(Checks {
        expect: read(expect)?,
        refuse: read(refuse)?,
    })
}

impl Checks {
    fn check(&self, traffic: &Traffic) -> bool {
        let find = |filter: &Filter| {
            let mut ids = Vec::new();
            traffic.visit(|row| ids.push(row.id));
            ids.into_iter()
                .filter_map(|id| traffic.get(id))
                .find(|row| filter.fits(row) && filter.fits_stored(row, traffic))
        };
        let mut met = true;
        for (words, filter) in &self.expect {
            if find(filter).is_none() {
                note(&format!("no request fits {words:?}"));
                met = false;
            }
        }
        for (words, filter) in &self.refuse {
            if let Some(row) = find(filter) {
                let line = sayswhat_core::summary::Line::new(&row, false);
                note(&format!("a request fits {words:?}: {}", line.text()));
                met = false;
            }
        }
        met
    }
}

/// Looks for a browser that takes the options above.
fn find() -> Option<PathBuf> {
    let mut places: Vec<PathBuf> = Vec::new();
    if cfg!(target_os = "macos") {
        for name in [
            "Google Chrome",
            "Chromium",
            "Microsoft Edge",
            "Brave Browser",
        ] {
            let inside = format!("{name}.app/Contents/MacOS/{name}");
            places.push(Path::new("/Applications").join(&inside));
            places.extend(std::env::home_dir().map(|home| home.join("Applications").join(&inside)));
        }
    } else if cfg!(windows) {
        let roots = ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"];
        for name in [
            r"Google\Chrome\Application\chrome.exe",
            r"Chromium\Application\chrome.exe",
            r"Microsoft\Edge\Application\msedge.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
        ] {
            places.extend(
                roots
                    .iter()
                    .filter_map(std::env::var_os)
                    .map(|root| PathBuf::from(root).join(name)),
            );
        }
    } else {
        let path: OsString = std::env::var_os("PATH").unwrap_or_default();
        for name in [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "microsoft-edge",
            "brave-browser",
        ] {
            places.extend(std::env::split_paths(&path).map(|directory| directory.join(name)));
        }
    }
    places.into_iter().find(|place| place.is_file())
}
