//! The list of certificates that this system trusts, and our place on it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls_platform_verifier::Verifier;

use crate::authority::Authority;

#[derive(Debug, thiserror::Error)]
pub enum ListError {
    #[error("{0} could not be started: {1}")]
    Start(String, io::Error),
    #[error("{0} failed: {1}")]
    Failed(String, String),
    #[error("{0}: {1}")]
    File(PathBuf, io::Error),
    #[error("only root can change this list. Run this as root: {0}")]
    Root(String),
    #[error("this system has no list that sayswhat knows")]
    Unknown,
    #[error("the system says it is done, but it still {0}")]
    Unchanged(&'static str),
    #[error("the certificate could not be checked: {0}")]
    Check(String),
}

#[cfg(any(target_os = "macos", windows))]
fn run(program: &str, arguments: &[&std::ffi::OsStr]) -> Result<String, ListError> {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .map_err(|error| ListError::Start(program.into(), error))?;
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
    Err(ListError::Failed(program.into(), why.trim().to_owned()))
}

/// Whether the system accepts a certificate that this authority made. The answer comes from the
/// same check that programs use, and not from reading a list.
pub fn is_trusted(authority: &Authority) -> Result<bool, ListError> {
    let check = |error: &dyn std::fmt::Display| ListError::Check(error.to_string());
    let card = authority.card().map_err(|error| check(&error))?;
    let host = card
        .only
        .first()
        .map_or("check.sayswhat.test", String::as_str);
    let leaf = authority.leaf(host).map_err(|error| check(&error))?;
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let system = Verifier::new(provider).map_err(|error| check(&error))?;
    let name = ServerName::try_from(host.to_owned()).map_err(|error| check(&error))?;
    let between = [CertificateDer::from(authority.der().to_vec())];
    Ok(system
        .verify_server_cert(&leaf, &between, &name, &[], UnixTime::now())
        .is_ok())
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{Authority, ListError, Path, run};

    const PROGRAM: &str = "/usr/bin/security";

    pub(super) fn add(file: &Path, _: &Authority) -> Result<(), ListError> {
        // For the servers of web sites only, and for this user only.
        let words = ["add-trusted-cert", "-r", "trustRoot", "-p", "ssl"].map(AsRef::as_ref);
        run(PROGRAM, &[&words[..], &[file.as_os_str()]].concat()).map(|_| ())
    }

    pub(super) fn remove(file: &Path, authority: &Authority) -> Result<(), ListError> {
        // Not every one that is in a keychain is trusted, so only the second step has to work.
        let asked = run(PROGRAM, &["remove-trusted-cert".as_ref(), file.as_os_str()]);
        // It fails too when there was no trust. After a no, the certificate stays where it is.
        if let Err(error) = asked
            && super::is_trusted(authority)?
        {
            // The trust is on the list of the administrator, which this command does not change.
            let elsewhere =
                matches!(&error, ListError::Failed(_, why) if why.contains("could not be found"));
            return Err(if elsewhere {
                ListError::Unchanged(
                    "trusts the certificate for every user, which an administrator has to end",
                )
            } else {
                error
            });
        }
        for print in found(authority)? {
            run(
                PROGRAM,
                &["delete-certificate", "-Z", &print].map(AsRef::as_ref),
            )?;
        }
        Ok(())
    }

    /// The ones with our name in the keychains, by their SHA-1.
    pub(super) fn found(authority: &Authority) -> Result<Vec<String>, ListError> {
        // Without a name this would find every certificate there is.
        let card = authority
            .card()
            .map_err(|error| ListError::Check(error.to_string()))?;
        let name = card.name;
        let words = ["find-certificate", "-a", "-Z", "-c", &name].map(AsRef::as_ref);
        let text = match run(PROGRAM, &words) {
            Err(ListError::Failed(_, why)) if why.contains("could not be found") => {
                return Ok(Vec::new());
            }
            other => other?,
        };
        // Only this one may be deleted, whatever else has a name like it.
        let own = authority.sha1();
        let prints = text
            .lines()
            .filter_map(|line| line.strip_prefix("SHA-1 hash:"))
            .map(str::trim)
            .filter(|print| print.eq_ignore_ascii_case(&own));
        Ok(prints.map(ToOwned::to_owned).collect())
    }
}

#[cfg(windows)]
mod platform {
    use super::{Authority, ListError, Path, run};

    const PROGRAM: &str = "certutil.exe";
    /// What it says when there is no such certificate, or no list at all.
    const NOT_FOUND: [&str; 3] = ["80090011", "80092004", "80070002"];

    pub(super) fn add(file: &Path, _: &Authority) -> Result<(), ListError> {
        // Windows shows the certificate and asks the person.
        let words = ["-user", "-addstore", "Root"].map(AsRef::as_ref);
        run(PROGRAM, &[&words[..], &[file.as_os_str()]].concat()).map(|_| ())
    }

    pub(super) fn remove(_: &Path, authority: &Authority) -> Result<(), ListError> {
        for print in found(authority)? {
            run(
                PROGRAM,
                &["-user", "-delstore", "Root", &print].map(AsRef::as_ref),
            )?;
        }
        Ok(())
    }

    pub(super) fn found(authority: &Authority) -> Result<Vec<String>, ListError> {
        let print = authority.sha1();
        let words = ["-user", "-store", "Root", &print].map(AsRef::as_ref);
        match run(PROGRAM, &words) {
            Ok(_) => Ok(vec![print.clone()]),
            // The words are in the language of the system, and the number is not.
            Err(ListError::Failed(_, why)) if NOT_FOUND.iter().any(|code| why.contains(code)) => {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod platform {
    use super::{Authority, Command, ListError, Path, PathBuf, fs};

    /// Where a system keeps the certificates of its owner, and what makes it read them.
    const LISTS: &[(&str, &str, &[&str])] = &[
        (
            "/usr/local/share/ca-certificates",
            "update-ca-certificates",
            &["--fresh"],
        ),
        (
            "/etc/pki/ca-trust/source/anchors",
            "update-ca-trust",
            &["extract"],
        ),
        (
            "/etc/ca-certificates/trust-source/anchors",
            "update-ca-trust",
            &["extract"],
        ),
        (
            "/usr/share/pki/trust/anchors",
            "update-ca-certificates",
            &[],
        ),
    ];

    fn list() -> Result<(PathBuf, &'static str, &'static [&'static str]), ListError> {
        let known = LISTS
            .iter()
            .find(|(directory, ..)| Path::new(directory).is_dir());
        let (directory, program, words) = known.ok_or(ListError::Unknown)?;
        Ok((Path::new(directory).join("sayswhat.crt"), program, words))
    }

    fn quote(path: &Path) -> String {
        format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
    }

    fn refresh(program: &str, words: &[&str]) -> Result<(), ListError> {
        let output = Command::new(program)
            .args(words)
            .output()
            .map_err(|error| ListError::Start(program.into(), error))?;
        if output.status.success() {
            return Ok(());
        }
        let why = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(ListError::Failed(program.into(), why))
    }

    fn denied(error: std::io::Error, path: &Path, command: String) -> ListError {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            ListError::Root(command)
        } else {
            ListError::File(path.into(), error)
        }
    }

    pub(super) fn add(file: &Path, _: &Authority) -> Result<(), ListError> {
        let (place, program, words) = list()?;
        let command = format!(
            "install -m 644 {} {} && {program} {}",
            quote(file),
            quote(&place),
            words.join(" ")
        );
        fs::copy(file, &place).map_err(|error| denied(error, &place, command))?;
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o644);
        fs::set_permissions(&place, open).map_err(|error| ListError::File(place.clone(), error))?;
        refresh(program, words)
    }

    pub(super) fn remove(_: &Path, _: &Authority) -> Result<(), ListError> {
        let (place, program, words) = list()?;
        if place.symlink_metadata().is_err() {
            return Ok(());
        }
        let command = format!("rm {} && {program} {}", quote(&place), words.join(" "));
        fs::remove_file(&place).map_err(|error| denied(error, &place, command))?;
        refresh(program, words)
    }

    pub(super) fn found(_: &Authority) -> Result<Vec<String>, ListError> {
        let place = match list() {
            Ok((place, ..)) => place,
            Err(ListError::Unknown) => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let there = place.symlink_metadata().is_ok();
        Ok(there
            .then(|| place.display().to_string())
            .into_iter()
            .collect())
    }
}

/// Puts the certificate in a file, which the programs of the systems want.
fn with_file<T>(
    authority: &Authority,
    run: impl FnOnce(&Path) -> Result<T, ListError>,
) -> Result<T, ListError> {
    let directory =
        tempfile::tempdir().map_err(|error| ListError::File(std::env::temp_dir(), error))?;
    let path = directory.path().join("sayswhat.crt");
    fs::write(&path, authority.pem()).map_err(|error| ListError::File(path.clone(), error))?;
    run(&path)
}

/// Makes this system trust the authority, and looks whether it does.
pub fn trust(authority: &Authority, home: &Path) -> Result<(), ListError> {
    // Commands for root name a file that is still there when they are run.
    let kept = home.join(crate::authority::COPY);
    fs::write(&kept, authority.pem()).map_err(|error| ListError::File(kept.clone(), error))?;
    platform::add(&kept, authority)?;
    _ = fs::remove_file(&kept);
    if is_trusted(authority)? {
        Ok(())
    } else {
        Err(ListError::Unchanged("does not trust the certificate"))
    }
}

/// Whether there is something to take off the list. A system can trust what is not in it any more.
pub fn is_left(authority: &Authority) -> Result<bool, ListError> {
    Ok(!platform::found(authority)?.is_empty() || is_trusted(authority)?)
}

/// Takes the authority off the list, and looks whether it is gone.
pub fn distrust(authority: &Authority) -> Result<(), ListError> {
    with_file(authority, |file| platform::remove(file, authority))?;
    if !platform::found(authority)?.is_empty() {
        return Err(ListError::Unchanged("has the certificate"));
    }
    if is_trusted(authority)? {
        return Err(ListError::Unchanged("trusts the certificate"));
    }
    Ok(())
}
