//! Where files go on each system.

use std::path::PathBuf;

const NAME: &str = "sayswhat";
const SUPPORT: &str = "Library/Application Support";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} is not set, so there is no place for the files of this user")]
pub struct NoPlace(&'static str);

/// The directories of this program for the current user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The certificate and its key.
    pub data: PathBuf,
    /// Rules and settings.
    pub config: PathBuf,
    /// What has to be put back after a crash.
    pub state: PathBuf,
    /// The traffic, in files without a name.
    pub cache: PathBuf,
}

impl Places {
    pub fn of_user() -> Result<Self, NoPlace> {
        Self::from(|name| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
    }

    fn from(get: impl Fn(&str) -> Option<PathBuf>) -> Result<Self, NoPlace> {
        if cfg!(windows) {
            let local = get("LOCALAPPDATA")
                .ok_or(NoPlace("LOCALAPPDATA"))?
                .join(NAME);
            let roaming = get("APPDATA").ok_or(NoPlace("APPDATA"))?.join(NAME);
            return Ok(Self {
                data: local.join("data"),
                config: roaming,
                state: local.join("state"),
                cache: local.join("cache"),
            });
        }
        let home = get("HOME").ok_or(NoPlace("HOME"))?;
        let place = |variable: &str, elsewhere: &str, mac: &str| {
            // A relative path in these variables has no meaning, and is to be ignored.
            let given = get(variable).filter(|path| path.is_absolute());
            let own = if cfg!(target_os = "macos") {
                mac
            } else {
                elsewhere
            };
            given.unwrap_or_else(|| home.join(own)).join(NAME)
        };
        Ok(Self {
            data: place("XDG_DATA_HOME", ".local/share", SUPPORT),
            config: place("XDG_CONFIG_HOME", ".config", SUPPORT),
            state: place("XDG_STATE_HOME", ".local/state", SUPPORT),
            cache: place("XDG_CACHE_HOME", ".cache", "Library/Caches"),
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn follows_the_variables() {
        let places = Places::from(|name| match name {
            "HOME" => Some("/home/ann".into()),
            "XDG_DATA_HOME" => Some("/data".into()),
            "XDG_CACHE_HOME" => Some("relative".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(places.data, PathBuf::from("/data/sayswhat"));
        assert!(places.cache.starts_with("/home/ann") && places.config.ends_with("sayswhat"));
        assert_eq!(
            Places::from(|_| None).unwrap_err().to_string(),
            "HOME is not set, so there is no place for the files of this user"
        );
    }
}
