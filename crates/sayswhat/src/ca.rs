//! The certificate authority of this user.

use std::io::{self, Write};
use std::path::Path;

use sayswhat_core::authority::Authority;
use sayswhat_core::places::Places;
use sayswhat_core::trust;

use crate::arguments::Ca;
use crate::session::closed;
use crate::{Failure, note};

pub(crate) fn perform(command: &Ca) -> Result<u8, Failure> {
    let data = Places::of_user().map_err(Failure::new)?.data;
    let none = || Failure::new("there is no certificate. Make one with `sayswhat ca make`");
    let load = || {
        Authority::load(&data)
            .map_err(Failure::new)?
            .ok_or_else(none)
    };
    match command {
        Ca::Make { only } => {
            if Authority::load(&data).map_err(Failure::new)?.is_some() {
                return Err(Failure::new(
                    "there is a certificate already. Remove it first with `sayswhat ca remove`",
                ));
            }
            let authority = Authority::create(&data, only).map_err(Failure::new)?;
            show(&authority, &data)
        }
        Ca::Show => {
            let authority = load()?;
            show(&authority, &data)
        }
        Ca::Export { file } => {
            let authority = load()?;
            if file == Path::new("-") {
                io::stdout()
                    .lock()
                    .write_all(authority.pem().as_bytes())
                    .or_else(closed)?;
            } else {
                std::fs::write(file, authority.pem()).map_err(|error| Failure::at(file, &error))?;
            }
            Ok(0)
        }
        Ca::Trust => {
            trust::trust(&load()?, &data).map_err(Failure::new)?;
            note("this system trusts the certificate");
            note(ELSEWHERE);
            Ok(0)
        }
        Ca::Untrust => {
            trust::distrust(&load()?).map_err(Failure::new)?;
            note("this system does not trust the certificate");
            note(ELSEWHERE);
            Ok(0)
        }
        Ca::Remove => remove(&data),
    }
}

const ELSEWHERE: &str =
    "browsers and devices with a list of their own, such as Firefox and phones, were not looked at";

/// The certificate leaves the list first, because it is the way to find it there.
fn remove(data: &Path) -> Result<u8, Failure> {
    let known = Authority::load_any(data).map_err(|error| {
        Failure::new(format!(
            "{error}. Remove \"sayswhat\" from the list of this system by hand, and then this file"
        ))
    })?;
    let Some(authority) = known else {
        // The key can be gone while the system still lists the certificate.
        if trust::remove_strays().map_err(Failure::new)? > 0 {
            note(
                "the system listed a certificate of sayswhat without its key, and it is off the list now",
            );
            note(ELSEWHERE);
            return Ok(0);
        }
        if cfg!(any(target_os = "macos", windows)) {
            // A trust that was set by `ca trust` is found by the certificate, which needs the key here.
            note(
                "there was no key, and no certificate of sayswhat in a keychain. If this system still trusts one that was made earlier, remove \"sayswhat\" in its list of certificates by hand",
            );
        } else {
            note("there was no certificate");
        }
        return Ok(0);
    };
    if trust::is_left(&authority).map_err(Failure::new)? {
        trust::distrust(&authority).map_err(Failure::new)?;
        note("this system does not trust the certificate any more");
    }
    Authority::remove(data).map_err(Failure::new)?;
    note("the certificate and its key are gone from this machine");
    note(ELSEWHERE);
    Ok(0)
}

fn show(authority: &Authority, data: &Path) -> Result<u8, Failure> {
    let card = authority.card().map_err(Failure::new)?;
    let here = if trust::is_trusted(authority).map_err(Failure::new)? {
        "yes"
    } else {
        "no"
    };
    let only = if card.only.is_empty() {
        "every host".to_owned()
    } else {
        card.only.join(", ")
    };
    let until = if card.expired {
        format!("{} (expired)", card.until)
    } else {
        card.until.clone()
    };
    let text = format!(
        "name         {}\nsha-256      {}\nvalid until  {until}\nvalid for    {only}\ntrusted here {here}\nkey          {}\n",
        card.name,
        card.fingerprint,
        Authority::path(data).display()
    );
    io::stdout()
        .lock()
        .write_all(text.as_bytes())
        .or_else(closed)?;
    Ok(0)
}
