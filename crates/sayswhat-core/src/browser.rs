//! A browser with an empty profile that uses the proxy and accepts its certificates, and nothing
//! else of the machine does.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tempfile::TempDir;

/// Looks for a browser that takes the arguments below.
pub fn find() -> Option<PathBuf> {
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
            let roots = roots.iter().filter_map(std::env::var_os);
            places.extend(roots.map(|root| PathBuf::from(root).join(name)));
        }
    } else {
        let path = std::env::var_os("PATH").unwrap_or_default();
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

/// Whether a browser may be asked to open this. Everything else could be an option or a file.
pub fn is_page(url: &str) -> bool {
    ["http://", "https://", "about:"]
        .iter()
        .any(|scheme| url.starts_with(scheme))
}

/// `key` is the hash of the key of the certificates that the browser has to accept.
pub fn arguments(proxy: SocketAddr, key: &str, profile: &Path) -> Vec<OsString> {
    let mut directory = OsString::from("--user-data-dir=");
    directory.push(profile);
    let mut all = vec![directory];
    all.extend(
        [
            format!("--proxy-server=http://{proxy}"),
            // Without this, addresses of this machine would not go through the proxy.
            "--proxy-bypass-list=<-loopback>".into(),
            format!("--ignore-certificate-errors-spki-list={key}"),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-background-networking".into(),
        ]
        .map(OsString::from),
    );
    all
}

pub fn profile() -> std::io::Result<TempDir> {
    TempDir::with_prefix("sayswhat-browser-")
}

/// Removes the profile, and answers where it still is. On Windows its files are in use for a
/// moment after the end.
pub fn remove(profile: TempDir) -> Option<PathBuf> {
    let path = profile.keep();
    for _ in 0..20 {
        if std::fs::remove_dir_all(&path).is_ok() || !path.exists() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(path)
}

/// A browser that the window started. It ends with the window.
#[derive(Debug)]
pub struct Browser {
    child: Child,
    profile: Option<TempDir>,
}

impl Browser {
    pub fn start(program: &Path, proxy: SocketAddr, key: &str) -> std::io::Result<Self> {
        let profile = profile()?;
        let child = Command::new(program)
            .args(arguments(proxy, key, profile.path()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Self {
            child,
            profile: Some(profile),
        })
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        _ = self.child.kill();
        _ = self.child.wait();
        if let Some(profile) = self.profile.take() {
            remove(profile);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_pages_and_nothing_else() {
        assert!(is_page("https://a.test") && is_page("about:blank"));
        for wrong in [
            "file:///etc/passwd",
            "--load-extension=x",
            "javascript:x",
            "a.test",
        ] {
            assert!(!is_page(wrong), "{wrong}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn ends_the_browser_and_removes_its_profile() {
        let home = tempfile::tempdir().unwrap();
        let program = home.path().join("browser");
        std::fs::write(
            &program,
            "#!/bin/sh\necho \"$1\" > \"$0.told\"\nexec sleep 100\n",
        )
        .unwrap();
        std::fs::set_permissions(
            &program,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        let browser = Browser::start(&program, "127.0.0.1:1".parse().unwrap(), "key").unwrap();
        let profile = browser.profile.as_ref().unwrap().path().to_owned();
        assert!(profile.exists());
        drop(browser);
        assert!(!profile.exists());
        assert!(Browser::start(Path::new("/none"), "127.0.0.1:1".parse().unwrap(), "").is_err());
    }
}
