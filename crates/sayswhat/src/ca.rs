//! The certificate authority of this user.

use std::io::{self, Write};
use std::path::Path;

use sayswhat_core::authority::{Authority, Card};
use sayswhat_core::places::Places;

use crate::arguments::Ca;
use crate::session::closed;
use crate::{Failure, note};

pub(crate) fn perform(command: &Ca) -> Result<u8, Failure> {
    let data = Places::of_user().map_err(Failure::new)?.data;
    let none = || Failure::new("there is no certificate. Make one with `sayswhat ca make`");
    match command {
        Ca::Make { only } => {
            if Authority::load(&data).map_err(Failure::new)?.is_some() {
                return Err(Failure::new(
                    "there is a certificate already. Remove it first with `sayswhat ca remove`",
                ));
            }
            let authority = Authority::create(&data, only).map_err(Failure::new)?;
            show(&authority.card().map_err(Failure::new)?, &data)
        }
        Ca::Show => {
            let authority = Authority::load(&data)
                .map_err(Failure::new)?
                .ok_or_else(none)?;
            show(&authority.card().map_err(Failure::new)?, &data)
        }
        Ca::Export { file } => {
            let authority = Authority::load(&data)
                .map_err(Failure::new)?
                .ok_or_else(none)?;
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
        Ca::Remove => {
            if Authority::remove(&data).map_err(Failure::new)? {
                note("the certificate and its key are gone from this machine");
            } else {
                note("there was no certificate");
            }
            Ok(0)
        }
    }
}

fn show(card: &Card, data: &Path) -> Result<u8, Failure> {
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
        "name         {}\nsha-256      {}\nvalid until  {until}\nvalid for    {only}\nkey          {}\n",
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
