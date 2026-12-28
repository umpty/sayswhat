//! The proxy setting of the system, and how it is put back.
//!
//! The system gets the address of a file that says to use the proxy and otherwise to go direct.
//! When this program is gone the file is too, and systems then go direct by themselves. The old
//! setting is written to disk before anything changes, so that it can always be put back.

use std::fs;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::session::write_private;

const FILE: &str = "system-proxy.json";
const VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error("{0} could not be started: {1}")]
    Start(String, io::Error),
    #[error("{0} failed: {1}")]
    Failed(String, String),
    #[error("{0}: {1}")]
    File(PathBuf, io::Error),
    #[error("{0} does not hold a proxy setting. The setting of the system was not touched")]
    Damaged(PathBuf),
    #[error("another sayswhat that is running has set the system proxy")]
    Busy,
    #[error("the system did not take over the setting")]
    Ignored,
    #[error(
        "this system has no proxy setting that sayswhat knows. Use `sayswhat run` or set {0} by hand"
    )]
    Unknown(String),
}

/// One place where the system keeps the address of a proxy file, and what was in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    /// The network service on macOS. The other systems have one place.
    pub place: String,
    pub on: bool,
    pub url: String,
    /// The mode on GNOME, which is more than on or off.
    #[serde(default)]
    pub mode: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Journal {
    version: u32,
    /// Ours, which tells later whether somebody else changed it since.
    url: String,
    before: Vec<Setting>,
}

/// Runs a program and answers what it printed.
fn run(program: &str, arguments: &[&str]) -> Result<String, SystemError> {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .map_err(|error| SystemError::Start(program.into(), error))?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    if output.status.success() {
        return Ok(text);
    }
    let why = String::from_utf8_lossy(&output.stderr);
    let why = if why.trim().is_empty() {
        text
    } else {
        why.into_owned()
    };
    // Somebody who says no to a question of the system gets no reason from it.
    let why = if why.trim().is_empty() {
        output.status.to_string()
    } else {
        why
    };
    Err(SystemError::Failed(program.into(), why.trim().to_owned()))
}

#[cfg(any(target_os = "macos", test))]
fn services(text: &str) -> Vec<String> {
    // The first line explains the star, which marks a service that is switched off.
    let names = text
        .lines()
        .skip(1)
        .filter(|line| !line.starts_with('*') && !line.trim().is_empty());
    names.map(ToOwned::to_owned).collect()
}

#[cfg(any(target_os = "macos", test))]
fn automatic(place: &str, text: &str) -> Setting {
    let field = |name: &str| {
        let line = text.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap_or_default().trim().to_owned()
    };
    let url = field("URL:");
    Setting {
        place: place.into(),
        on: field("Enabled:") == "Yes",
        url: if url == "(null)" { String::new() } else { url },
        mode: String::new(),
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{Setting, SystemError, automatic, run, services};

    const PROGRAM: &str = "/usr/sbin/networksetup";

    pub(super) fn read() -> Result<Vec<Setting>, SystemError> {
        let names = services(&run(PROGRAM, &["-listallnetworkservices"])?);
        let one = |name: &String| Ok(automatic(name, &run(PROGRAM, &["-getautoproxyurl", name])?));
        names.iter().map(one).collect()
    }

    pub(super) fn write(setting: &Setting) -> Result<(), SystemError> {
        if !setting.url.is_empty() {
            run(PROGRAM, &["-setautoproxyurl", &setting.place, &setting.url])?;
        }
        let state = if setting.on { "on" } else { "off" };
        run(PROGRAM, &["-setautoproxystate", &setting.place, state])?;
        Ok(())
    }

    /// The address cannot be emptied, only switched off, so ours stays there without effect.
    pub(super) fn is_back(before: &Setting, now: &Setting) -> bool {
        now.on == before.on && (now.url == before.url || before.url.is_empty())
    }
}

#[cfg(windows)]
mod platform {
    use super::{Setting, SystemError, run};

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const VALUE: &str = "AutoConfigURL";

    pub(super) fn read() -> Result<Vec<Setting>, SystemError> {
        // The whole key is read, because asking for a value that is not there is an error.
        let text = run("reg.exe", &["query", KEY])?;
        let line = text
            .lines()
            .find_map(|line| line.trim().strip_prefix(VALUE));
        let url = line
            .and_then(|line| line.trim().strip_prefix("REG_SZ"))
            .unwrap_or_default()
            .trim();
        Ok(vec![Setting {
            place: "user".into(),
            on: !url.is_empty(),
            url: url.into(),
            mode: String::new(),
        }])
    }

    pub(super) fn write(setting: &Setting) -> Result<(), SystemError> {
        if setting.on {
            run(
                "reg.exe",
                &[
                    "add",
                    KEY,
                    "/v",
                    VALUE,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &setting.url,
                    "/f",
                ],
            )?;
        } else if read()?.iter().any(|now| now.on) {
            run("reg.exe", &["delete", KEY, "/v", VALUE, "/f"])?;
        }
        Ok(())
    }

    pub(super) fn is_back(before: &Setting, now: &Setting) -> bool {
        before == now
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod platform {
    use super::{Setting, SystemError, run};

    const SCHEMA: &str = "org.gnome.system.proxy";

    fn get(key: &str) -> Result<String, SystemError> {
        Ok(run("gsettings", &["get", SCHEMA, key])?
            .trim()
            .trim_matches('\'')
            .to_owned())
    }

    pub(super) fn read() -> Result<Vec<Setting>, SystemError> {
        let mode = get("mode")?;
        Ok(vec![Setting {
            place: "user".into(),
            on: mode == "auto",
            url: get("autoconfig-url")?,
            mode,
        }])
    }

    pub(super) fn write(setting: &Setting) -> Result<(), SystemError> {
        run(
            "gsettings",
            &["set", SCHEMA, "autoconfig-url", &setting.url],
        )?;
        let mode = if setting.mode.is_empty() {
            "auto"
        } else {
            &setting.mode
        };
        run("gsettings", &["set", SCHEMA, "mode", mode])?;
        Ok(())
    }

    pub(super) fn is_back(before: &Setting, now: &Setting) -> bool {
        before == now
    }
}

fn load(path: &Path) -> Result<Option<Journal>, SystemError> {
    let text = match fs::read(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(SystemError::File(path.into(), error)),
    };
    let journal: Journal =
        serde_json::from_slice(&text).map_err(|_| SystemError::Damaged(path.into()))?;
    if journal.version > VERSION {
        return Err(SystemError::Damaged(path.into()));
    }
    Ok(Some(journal))
}

fn answers(url: &str) -> bool {
    let address = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split('/').next());
    let address = address.and_then(|address| address.parse::<SocketAddr>().ok());
    address.is_some_and(|address| {
        TcpStream::connect_timeout(&address, Duration::from_millis(500)).is_ok()
    })
}

pub fn file_address(proxy: SocketAddr) -> String {
    format!("http://{proxy}/proxy.pac")
}

/// Sets the system to this proxy, and keeps what was there before in `state`.
pub fn set(state: &Path, proxy: SocketAddr) -> Result<(), SystemError> {
    let url = file_address(proxy);
    let path = state.join(FILE);
    if let Some(earlier) = load(&path)? {
        if earlier.url != url && answers(&earlier.url) {
            return Err(SystemError::Busy);
        }
        restore(state)?;
    }
    let before = platform::read().map_err(|error| match error {
        SystemError::Start(..) => SystemError::Unknown(url.clone()),
        other => other,
    })?;
    let journal = Journal {
        version: VERSION,
        url: url.clone(),
        before,
    };
    let text =
        serde_json::to_vec_pretty(&journal).map_err(|_| SystemError::Damaged(path.clone()))?;
    write_private(&path, &text).map_err(|error| SystemError::File(path.clone(), error))?;
    for setting in &journal.before {
        let ours = Setting {
            place: setting.place.clone(),
            on: true,
            url: url.clone(),
            mode: String::new(),
        };
        if let Err(error) = platform::write(&ours) {
            _ = restore(state);
            return Err(error);
        }
    }
    if platform::read()?.iter().all(|now| now.on && now.url == url) {
        Ok(())
    } else {
        _ = restore(state);
        Err(SystemError::Ignored)
    }
}

/// Puts back what was there, where ours still stands. Answers whether there was anything to do.
pub fn restore(state: &Path) -> Result<bool, SystemError> {
    let path = state.join(FILE);
    let Some(journal) = load(&path)? else {
        return Ok(false);
    };
    for now in platform::read()? {
        // Somebody chose another setting since then, and that one counts.
        if now.url != journal.url || !now.on {
            continue;
        }
        let before = journal
            .before
            .iter()
            .find(|before| before.place == now.place);
        // A network service that is new had no setting.
        let off = Setting {
            on: false,
            url: String::new(),
            mode: "none".into(),
            ..now
        };
        platform::write(before.unwrap_or(&off))?;
    }
    let back = platform::read()?;
    let ours = back.iter().any(|now| now.on && now.url == journal.url);
    let same = journal.before.iter().all(|before| {
        let now = back.iter().find(|now| now.place == before.place);
        now.is_none_or(|now| platform::is_back(before, now) || now.url != journal.url)
    });
    if ours || !same {
        return Err(SystemError::Ignored);
    }
    fs::remove_file(&path).map_err(|error| SystemError::File(path, error))?;
    Ok(true)
}

/// Puts back what a run that was killed left behind. A run that still answers keeps its setting.
pub fn recover(state: &Path) -> Result<bool, SystemError> {
    match load(&state.join(FILE))? {
        Some(journal) if !answers(&journal.url) => restore(state),
        _ => Ok(false),
    }
}

/// Whether the system uses this proxy now.
pub fn is_set(proxy: SocketAddr) -> bool {
    let url = file_address(proxy);
    platform::read().is_ok_and(|all| all.iter().any(|now| now.on && now.url == url))
}

/// The argument that makes this program the one that waits, see `guard`.
pub const GUARD: &str = "--put-proxy-back";

/// Waits until the other end of `input` is gone, which is when the proxy ended in any way, and
/// puts the setting back.
pub fn guard(state: &Path, mut input: impl Read) -> Result<bool, SystemError> {
    let mut nothing = [0; 16];
    while input.read(&mut nothing).unwrap_or(0) > 0 {}
    restore(state)
}

/// Starts this program once more as the guard. It ends when the answer is dropped, or with us.
pub fn start_guard() -> io::Result<std::process::Child> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg(GUARD)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // A key press in the terminal, or its end, is not for the guard.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    #[cfg(windows)]
    {
        const NEW_GROUP: u32 = 0x200;
        const NO_WINDOW: u32 = 0x0800_0000;
        std::os::windows::process::CommandExt::creation_flags(&mut command, NEW_GROUP | NO_WINDOW);
    }
    command.spawn()
}

/// The system proxy for as long as this lives.
#[derive(Debug)]
pub struct Hold {
    state: PathBuf,
    guard: std::process::Child,
}

impl Hold {
    pub fn new(state: &Path, proxy: SocketAddr) -> Result<Self, SystemError> {
        // The guard is there before the setting, so that there is no moment without it.
        let guard = start_guard()
            .map_err(|error| SystemError::Start("the guard of the proxy setting".into(), error))?;
        let hold = Self {
            state: state.into(),
            guard,
        };
        set(state, proxy)?;
        Ok(hold)
    }

    /// Puts the old setting back.
    pub fn end(self) -> Result<(), SystemError> {
        restore(&self.state).map(|_| ())
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        // The guard sees the end of its input, and does what was not done yet.
        drop(self.guard.stdin.take());
        _ = self.guard.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_macos_prints() {
        let text = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Old one\nUSB 10/100 LAN\n";
        assert_eq!(services(text), ["Wi-Fi", "USB 10/100 LAN"]);
        let on = automatic("Wi-Fi", "URL: http://a.test/x.pac\nEnabled: Yes\n");
        assert_eq!((on.on, on.url.as_str()), (true, "http://a.test/x.pac"));
        let off = automatic("Wi-Fi", "URL: (null)\nEnabled: No\n");
        assert_eq!((off.on, off.url.as_str()), (false, ""));
    }

    #[test]
    fn nothing_to_put_back_touches_nothing() {
        let state = tempfile::tempdir().unwrap();
        assert!(!restore(state.path()).unwrap());
        assert!(!recover(state.path()).unwrap());
        assert!(!guard(state.path(), io::empty()).unwrap());
        assert!(!state.path().join(FILE).exists());
    }

    #[test]
    fn a_damaged_or_newer_journal_is_kept_and_named() {
        let state = tempfile::tempdir().unwrap();
        for text in ["", "{}", r#"{"version":9,"url":"x","before":[]}"#] {
            fs::write(state.path().join(FILE), text).unwrap();
            assert!(matches!(
                restore(state.path()),
                Err(SystemError::Damaged(_))
            ));
            assert!(state.path().join(FILE).exists());
        }
    }

    #[test]
    fn a_run_that_still_answers_keeps_its_setting() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let state = tempfile::tempdir().unwrap();
        let url = file_address(listener.local_addr().unwrap());
        let journal = Journal {
            version: 1,
            url,
            before: Vec::new(),
        };
        fs::write(
            state.path().join(FILE),
            serde_json::to_vec(&journal).unwrap(),
        )
        .unwrap();
        assert!(!recover(state.path()).unwrap());
        assert!(matches!(
            set(state.path(), "127.0.0.1:1".parse().unwrap()),
            Err(SystemError::Busy)
        ));
        assert!(!answers("http://127.0.0.1:1/proxy.pac") && !answers("nonsense"));
    }
}
