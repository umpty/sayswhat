//! Rules: which requests they are for, and what they do.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::authority::is_host;
use crate::head::{Fields, is_name, is_value};
use crate::traffic::Side;
use crate::upstream::Target;

const VERSION: u32 = 1;
const LARGEST_FILE: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("{0}: {1}")]
    File(PathBuf, std::io::Error),
    #[error("{0} is not a file with rules: {1}")]
    Damaged(PathBuf, serde_json::Error),
    #[error("{0} was made by a newer version, with format {1}. Update to use it")]
    Newer(PathBuf, u32),
    #[error("rule {0:?}: {1}")]
    Rule(String, &'static str),
}

/// What a rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    /// Answers without asking the server.
    Answer {
        #[serde(default = "ok")]
        status: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
    },
    /// Closes the connection without an answer.
    Block {},
    /// Sends the request to another server.
    Send {
        to: String,
        #[serde(default)]
        keep_host: bool,
    },
    Change {
        side: Side,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        set: Vec<(String, String)>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        remove: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
    },
    /// Waits before the request goes on, and limits the speed of both bodies.
    Slow {
        #[serde(default)]
        wait_ms: u64,
        #[serde(default)]
        bytes_per_second: u64,
    },
    /// Holds the message until a person lets it go.
    Hold { side: Side },
}

fn ok() -> u16 {
    200
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default = "yes")]
    pub on: bool,
    /// Empty for every method.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    /// An address in which `*` stands for anything.
    pub url: String,
    #[serde(rename = "do")]
    pub action: Action,
}

#[derive(Debug, Serialize, Deserialize)]
struct Document {
    version: u32,
    #[serde(default)]
    rules: Vec<Rule>,
}

impl Rule {
    pub fn check(&self) -> Result<(), RuleError> {
        self.problem()
            .map_or(Ok(()), |why| Err(RuleError::Rule(self.name.clone(), why)))
    }

    fn problem(&self) -> Option<&'static str> {
        if self.name.trim().is_empty() {
            return Some("it has no name");
        }
        if self.url.trim().is_empty() {
            return Some("it has no address. Use * for every address");
        }
        if !self.method.is_empty() && !is_name(self.method.as_bytes()) {
            return Some("the method is not a word");
        }
        match &self.action {
            Action::Answer {
                status,
                headers,
                file,
                text,
            } => {
                if !(200..=599).contains(status) {
                    return Some("the status is not between 200 and 599");
                }
                if file.is_some() && text.is_some() {
                    return Some("it has both a file and a text");
                }
                pairs(headers)
            }
            Action::Block {} | Action::Hold { .. } => None,
            Action::Send { to, .. } => target(to).is_none().then_some(
                "the server is not like https://host or http://host:port, without a path",
            ),
            Action::Change {
                side,
                set,
                remove,
                status,
            } => {
                if set.is_empty() && remove.is_empty() && status.is_none() {
                    return Some("it changes nothing");
                }
                if status
                    .is_some_and(|status| *side == Side::Request || !(200..=599).contains(&status))
                {
                    return Some("only an answer has a status, between 200 and 599");
                }
                if remove.iter().any(|name| !is_name(name.as_bytes())) {
                    return Some("a header to remove has no valid name");
                }
                if set
                    .iter()
                    .map(|(name, _)| name)
                    .chain(remove)
                    .any(|name| is_framing(name))
                {
                    return Some(
                        "Content-Length and Transfer-Encoding follow from the body and cannot be changed",
                    );
                }
                pairs(set)
            }
            Action::Slow {
                wait_ms,
                bytes_per_second,
            } => {
                if *wait_ms == 0 && *bytes_per_second == 0 {
                    return Some("it slows nothing down");
                }
                (*wait_ms > 600_000).then_some("it waits longer than ten minutes")
            }
        }
    }

    fn matches(&self, method: &str, url: &str) -> bool {
        self.on
            && (self.method.is_empty() || self.method.eq_ignore_ascii_case(method))
            && matches(self.url.trim(), url)
    }
}

pub fn is_framing(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding")
}

fn pairs(headers: &[(String, String)]) -> Option<&'static str> {
    if headers.iter().any(|(name, _)| !is_name(name.as_bytes())) {
        return Some("a header has no valid name");
    }
    let bad = headers.iter().any(|(_, value)| !is_value(value.as_bytes()));
    bad.then_some("a header has a line break in its value")
}

/// Reads `https://host:port`.
pub fn target(text: &str) -> Option<Target> {
    let (scheme, rest) = text.trim().split_once("://")?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port) = split_port(rest, if secure { 443 } else { 80 })?;
    Some(Target {
        secure,
        host,
        port,
        via: None,
    })
}

/// Reads `host`, `host:port` or `[address]:port`.
pub fn split_port(text: &str, default: u16) -> Option<(String, u16)> {
    let port = |text: &str| {
        let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
        digits
            .then(|| text.parse::<u16>().ok())
            .flatten()
            .filter(|port| *port > 0)
    };
    if let Some(rest) = text.strip_prefix('[') {
        let (address, rest) = rest.split_once(']')?;
        address.parse::<std::net::Ipv6Addr>().ok()?;
        let port = match rest {
            "" => default,
            rest => port(rest.strip_prefix(':')?)?,
        };
        return Some((address.to_owned(), port));
    }
    let (host, port) = match text.rsplit_once(':') {
        Some((host, digits)) => (host, port(digits)?),
        None => (text, default),
    };
    is_host(host.strip_suffix('.').unwrap_or(host)).then(|| (host.to_ascii_lowercase(), port))
}

/// Compares an address with a pattern in which `*` stands for anything. A pattern without a scheme
/// is for both, and one without a path is for all paths.
fn matches(pattern: &str, url: &str) -> bool {
    let (rest, url) = if pattern == "*" {
        return true;
    } else if pattern.contains("://") {
        (pattern, url)
    } else {
        (pattern, url.split_once("://").map_or(url, |(_, rest)| rest))
    };
    let from = rest.find("://").map_or(0, |at| at + 3);
    let to = url.find("://").map_or(0, |at| at + 3);
    let slash = rest[from..].find('/').map_or(rest.len(), |at| from + at);
    let end = url[to..].find('/').map_or(url.len(), |at| to + at);
    let host = glob(
        &rest[..slash].to_ascii_lowercase(),
        &url[..end].to_ascii_lowercase(),
    );
    if rest[..slash].contains('*') && slash < rest.len() {
        // A star in the host may not swallow a slash, or a rule for one host would reach another.
        return host && glob(&rest[slash..], &url[end..]);
    }
    host && (slash == rest.len() || glob(&rest[slash..], &url[end..]))
}

/// Whether a pattern could be for some address of this host.
fn may_match(pattern: &str, origin: &str) -> bool {
    let from = pattern.find("://").map_or(0, |at| at + 3);
    let slash = pattern[from..]
        .find('/')
        .map_or(pattern.len(), |at| from + at);
    matches(&pattern[..slash], origin)
}

/// Compares the name of a host with a pattern.
pub fn is_like(pattern: &str, host: &str) -> bool {
    glob(
        &pattern.trim().to_ascii_lowercase(),
        &host.to_ascii_lowercase(),
    )
}

fn glob(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&b'*') {
            back = Some((p, t));
            p += 1;
        } else if pattern.get(p) == Some(&text[t]) {
            p += 1;
            t += 1;
        } else if let Some((star, from)) = back {
            back = Some((star, from + 1));
            p = star + 1;
            t = from + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

/// Where the body of a made answer comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Bytes(Bytes),
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content: Content,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edit {
    pub set: Vec<(String, String)>,
    pub remove: Vec<String>,
    pub status: Option<u16>,
}

impl Edit {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn apply(&self, fields: &mut Fields) {
        for name in &self.remove {
            fields.remove(name);
        }
        for (name, value) in &self.set {
            fields.set(name, value.clone());
        }
    }
}

/// Everything that the rules say about one request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub names: Vec<Arc<str>>,
    pub block: bool,
    pub answer: Option<Made>,
    pub send: Option<(Target, bool)>,
    pub request: Edit,
    pub reply: Edit,
    pub wait: Duration,
    pub bytes_per_second: u64,
    pub hold_request: bool,
    pub hold_answer: bool,
}

/// A list of rules that was checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules(Vec<Rule>);

impl Rules {
    pub fn new(rules: Vec<Rule>) -> Result<Self, RuleError> {
        for rule in &rules {
            rule.check()?;
        }
        Ok(Self(rules))
    }

    pub fn list(&self) -> &[Rule] {
        &self.0
    }

    /// Reads a file. A file name in a rule is taken from the directory of the file.
    pub fn load(path: &Path) -> Result<Self, RuleError> {
        let text = std::fs::read(path).map_err(|error| RuleError::File(path.into(), error))?;
        let damaged = |error| RuleError::Damaged(path.into(), error);
        let any: serde_json::Value = serde_json::from_slice(&text).map_err(damaged)?;
        let version = any
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if version > u64::from(VERSION) {
            return Err(RuleError::Newer(
                path.into(),
                u32::try_from(version).unwrap_or(u32::MAX),
            ));
        }
        let document: Document = serde_json::from_value(any).map_err(damaged)?;
        let base = path.parent().unwrap_or(Path::new(""));
        let mut rules = document.rules;
        for rule in &mut rules {
            if let Action::Answer {
                file: Some(file), ..
            } = &mut rule.action
            {
                *file = base.join(&*file);
            }
        }
        Self::new(rules)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        let document = Document {
            version: VERSION,
            rules: self.0.clone(),
        };
        serde_json::to_vec_pretty(&document)
    }

    pub fn needs_a_person(&self) -> bool {
        self.0
            .iter()
            .any(|rule| rule.on && matches!(rule.action, Action::Hold { .. }))
    }

    /// Whether requests to this server may never have to reach it, or reach another one.
    pub fn may_replace(&self, target: &Target) -> bool {
        let origin = format!("{}://{}", target.scheme(), target.authority());
        self.0.iter().any(|rule| {
            rule.on
                && matches!(
                    rule.action,
                    Action::Answer { .. } | Action::Block {} | Action::Send { .. }
                )
                && may_match(rule.url.trim(), &origin)
        })
    }

    pub fn plan(&self, method: &str, url: &str) -> Plan {
        let mut plan = Plan::default();
        for rule in self.0.iter().filter(|rule| rule.matches(method, url)) {
            if plan.block || plan.answer.is_some() {
                break;
            }
            plan.names.push(rule.name.as_str().into());
            match &rule.action {
                Action::Answer {
                    status,
                    headers,
                    file,
                    text,
                } => {
                    let content = match (file, text) {
                        (Some(file), _) => Content::File(file.clone()),
                        (None, text) => Content::Bytes(text.clone().unwrap_or_default().into()),
                    };
                    plan.answer = Some(Made {
                        status: *status,
                        headers: headers.clone(),
                        content,
                    });
                }
                Action::Block {} => plan.block = true,
                Action::Send { to, keep_host } => {
                    plan.send = target(to).map(|target| (target, *keep_host));
                }
                Action::Change {
                    side,
                    set,
                    remove,
                    status,
                } => {
                    let edit = match side {
                        Side::Request => &mut plan.request,
                        Side::Answer => &mut plan.reply,
                    };
                    edit.set.retain(|(name, _)| {
                        !remove.iter().any(|gone| gone.eq_ignore_ascii_case(name))
                    });
                    edit.set.extend(set.iter().cloned());
                    edit.remove.extend(remove.iter().cloned());
                    edit.status = status.or(edit.status);
                }
                Action::Slow {
                    wait_ms,
                    bytes_per_second,
                } => {
                    plan.wait += Duration::from_millis(*wait_ms);
                    if *bytes_per_second > 0 {
                        plan.bytes_per_second = match plan.bytes_per_second {
                            0 => *bytes_per_second,
                            earlier => earlier.min(*bytes_per_second),
                        };
                    }
                }
                Action::Hold {
                    side: Side::Request,
                } => plan.hold_request = true,
                Action::Hold { side: Side::Answer } => plan.hold_answer = true,
            }
        }
        plan
    }
}

/// Opens the file of a made answer. Only a plain file, and only up to 4 GB.
pub fn open_file(path: &Path) -> std::io::Result<(std::fs::File, u64)> {
    let before = std::fs::metadata(path)?;
    if !before.is_file() {
        return Err(std::io::Error::other("this is not a file"));
    }
    let file = std::fs::File::open(path)?;
    let length = file.metadata()?.len();
    if length > LARGEST_FILE {
        return Err(std::io::Error::other("the file is larger than 4 GB"));
    }
    Ok((file, length))
}

/// The type of a file by its name, for answers from a file.
pub fn media_of(path: &Path) -> &'static str {
    let extension = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    match extension.as_str() {
        "json" | "map" => "application/json",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "woff2" => "font/woff2",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(url: &str, action: Action) -> Rule {
        Rule {
            name: "r".into(),
            on: true,
            method: String::new(),
            url: url.into(),
            action,
        }
    }

    #[test]
    fn compares_addresses() {
        for (pattern, url, yes) in [
            ("*", "https://a.test/", true),
            ("a.test", "https://a.test/x?y", true),
            ("a.test", "http://a.test/", true),
            ("A.test/X", "http://a.test/X", true),
            ("a.test/X", "http://a.test/x", false),
            ("a.test", "https://b.a.test/", false),
            ("a.test", "https://a.test:8443/", false),
            ("a.test:*", "https://a.test:8443/", true),
            ("*.a.test/api/*", "https://b.a.test/api/x", true),
            ("*.a.test/api/*", "https://evil.test/b.a.test/api/x", false),
            ("https://*.a.test", "http://b.a.test/", false),
            ("https://a.test/*.js", "https://a.test/x/y.js", true),
            ("https://a.test/*.js", "https://a.test/x/y.js?v=1", false),
            ("https://a.test/a*b*c", "https://a.test/aXbXbXc", true),
            ("https://a.test/a*b*c", "https://a.test/aXbXbX", false),
        ] {
            assert_eq!(matches(pattern, url), yes, "{pattern} {url}");
        }
    }

    #[test]
    fn a_pattern_with_many_stars_ends() {
        let pattern = format!("a.test/{}b", "a*".repeat(60));
        assert!(!matches(
            &pattern,
            &format!("http://a.test/{}", "a".repeat(5000))
        ));
    }

    #[test]
    fn knows_for_which_hosts_it_is_needed() {
        let send = Action::Send {
            to: "http://localhost:3000".into(),
            keep_host: false,
        };
        let rules = Rules::new(vec![rule("https://a.test/api/*", send)]).unwrap();
        let target = |host: &str| Target {
            secure: true,
            host: host.into(),
            port: 443,
            via: None,
        };
        assert!(rules.may_replace(&target("a.test")));
        assert!(!rules.may_replace(&target("b.test")));
        let hold = rule("a.test", Action::Hold { side: Side::Answer });
        let rules = Rules::new(vec![hold]).unwrap();
        assert!(!rules.may_replace(&target("a.test")));
        assert!(rules.needs_a_person());
    }

    #[test]
    fn joins_what_the_rules_say() {
        let change = |side, set: &[(&str, &str)], remove: &[&str], status| Action::Change {
            side,
            set: set
                .iter()
                .map(|(a, b)| ((*a).into(), (*b).into()))
                .collect(),
            remove: remove.iter().map(|name| (*name).into()).collect(),
            status,
        };
        let rules = Rules::new(vec![
            rule(
                "a.test",
                change(Side::Request, &[("A", "1"), ("B", "1")], &[], None),
            ),
            rule("a.test", change(Side::Request, &[("B", "2")], &["a"], None)),
            rule("a.test", change(Side::Answer, &[], &[], Some(500))),
            rule(
                "a.test",
                Action::Slow {
                    wait_ms: 5,
                    bytes_per_second: 100,
                },
            ),
            rule(
                "a.test",
                Action::Slow {
                    wait_ms: 5,
                    bytes_per_second: 50,
                },
            ),
            rule("a.test/x", Action::Block {}),
            rule(
                "a.test",
                Action::Hold {
                    side: Side::Request,
                },
            ),
        ])
        .unwrap();
        let plan = rules.plan("GET", "https://a.test/");
        assert_eq!(plan.names.len(), 6);
        assert_eq!(plan.wait, Duration::from_millis(10));
        assert_eq!(
            (plan.bytes_per_second, plan.reply.status, plan.hold_request),
            (50, Some(500), true)
        );
        let mut fields = Fields(vec![crate::head::Field::new("a", "0")]);
        plan.request.apply(&mut fields);
        assert_eq!(
            (fields.text("a"), fields.text("b")),
            (String::new(), "2".into())
        );
        let plan = rules.plan("GET", "https://a.test/x");
        assert!(plan.block && !plan.hold_request);
        assert_eq!(rules.plan("GET", "https://b.test/"), Plan::default());
    }

    #[test]
    fn a_rule_that_is_off_or_for_another_method_does_nothing() {
        let mut off = rule("*", Action::Block {});
        off.on = false;
        let mut post = rule("*", Action::Block {});
        post.method = "post".into();
        let rules = Rules::new(vec![off, post]).unwrap();
        assert!(!rules.plan("GET", "http://a.test/").block);
        assert!(rules.plan("POST", "http://a.test/").block);
    }

    #[test]
    fn refuses_rules_that_cannot_work() {
        let change = |set: &str, value: &str| Action::Change {
            side: Side::Answer,
            set: vec![(set.into(), value.into())],
            remove: Vec::new(),
            status: None,
        };
        let answer = |status, file: Option<&str>, text: Option<&str>| Action::Answer {
            status,
            headers: Vec::new(),
            file: file.map(Into::into),
            text: text.map(Into::into),
        };
        for action in [
            change("Content-Length", "1"),
            change("a b", "1"),
            change("a", "1\r\nb: 2"),
            answer(101, None, None),
            answer(200, Some("a"), Some("b")),
            Action::Send {
                to: "a.test".into(),
                keep_host: false,
            },
            Action::Send {
                to: "http://a.test/path".into(),
                keep_host: false,
            },
            Action::Slow {
                wait_ms: 0,
                bytes_per_second: 0,
            },
            Action::Slow {
                wait_ms: 1_000_000,
                bytes_per_second: 0,
            },
            Action::Change {
                side: Side::Request,
                set: Vec::new(),
                remove: Vec::new(),
                status: Some(200),
            },
            Action::Change {
                side: Side::Request,
                set: Vec::new(),
                remove: Vec::new(),
                status: None,
            },
        ] {
            assert!(rule("*", action.clone()).check().is_err(), "{action:?}");
        }
        assert!(rule(" ", Action::Block {}).check().is_err());
    }

    #[test]
    fn reads_its_own_file_and_refuses_others() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rules.json");
        let text = r#"{"version":1,"rules":[
            {"name":"mock","url":"a.test/x","do":{"answer":{"file":"x.json"}}},
            {"name":"block","method":"GET","url":"*","on":false,"do":{"block":{}}}]}"#;
        std::fs::write(&path, text).unwrap();
        let rules = Rules::load(&path).unwrap();
        let Action::Answer { file, status, .. } = &rules.list()[0].action else {
            panic!("not an answer");
        };
        assert_eq!(
            (file.as_deref(), *status),
            (Some(home.path().join("x.json").as_path()), 200)
        );
        std::fs::write(&path, rules.to_json().unwrap()).unwrap();
        assert_eq!(Rules::load(&path).unwrap(), rules);
        for (text, part) in [
            (r#"{"version":2,"rules":[]}"#, "newer version"),
            ("{", "not a file with rules"),
            (
                r#"{"version":1,"rules":[{"name":"a","url":"*","do":{"explode":{}}}]}"#,
                "not a file with rules",
            ),
            (
                r#"{"version":1,"rules":[{"name":"a","url":"*","extra":1,"do":{"block":{}}}]}"#,
                "extra",
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            assert!(
                Rules::load(&path).unwrap_err().to_string().contains(part),
                "{text}"
            );
        }
    }

    #[test]
    fn reads_servers() {
        assert_eq!(target("https://A.test").unwrap().to_string(), "a.test:443");
        assert_eq!(
            target("http://[::1]:8080/").unwrap().to_string(),
            "[::1]:8080"
        );
        for wrong in [
            "",
            "a.test",
            "ftp://a.test",
            "http://a.test/x",
            "http://u@a.test",
            "http://a.test:0",
            "http://a.test:99999",
            "http://[::1",
            "http://",
        ] {
            assert!(target(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn opens_only_plain_files() {
        let home = tempfile::tempdir().unwrap();
        assert!(open_file(home.path()).is_err());
        assert!(open_file(&home.path().join("none")).is_err());
        let path = home.path().join("a.json");
        std::fs::write(&path, "{}").unwrap();
        assert_eq!(open_file(&path).unwrap().1, 2);
        assert_eq!(media_of(&path), "application/json");
        assert_eq!(media_of(Path::new("x")), "application/octet-stream");
    }
}
