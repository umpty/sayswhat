//! Takes passwords, tokens and cookies out of what leaves the program.
//!
//! It works in two rounds. First everything is read, and every value with the name of a secret is
//! remembered. Then the same is written, where such a value is replaced wherever it stands, also
//! in a place without a name.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use regex::{Captures, Regex};

use crate::head::{Field, Fields};
use crate::json::{Token, Tokens};
use crate::media::Media;

/// Shorter values stand in too many places that mean something else.
const SHORTEST: usize = 6;

/// A value this long is not a word that stands for something else.
const LONG: usize = 20;

/// A value that looks drawn, to ask whether a name can be one of a secret whatever its value.
const SAMPLE: &str = "a1b2c3d4e5f6a7b8";

const NAMES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passwort",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "subscriptionkey",
    "functionskey",
    "sharedkey",
    "credential",
    "session",
    "sessid",
    "cookie",
    "csrf",
    "xsrf",
    "jwt",
    "bearer",
    "signature",
    "samlresponse",
    "samlrequest",
    "assertion",
    "onetimecode",
    "verificationcode",
    "cardnumber",
    "securitycode",
    "connectionstring",
    "appkey",
    "hmac",
    "mnemonic",
    "seedphrase",
    "kennwort",
    "wachtwoord",
    "motdepasse",
    "contrasena",
    "contrasea",
    "clave",
    "senha",
    "palavrapasse",
    "geheim",
];

const WHOLE_NAMES: &[&str] = &[
    "pass", "pin", "otp", "totp", "mfa", "cvv", "cvc", "sid", "sig", "auth", "ssn", "iban", "mdp",
];

/// Names that hold a secret in an address or a form, and all kinds of things elsewhere.
const IN_FORMS: &[&str] = &[
    "code", "key", "state", "nonce", "ticket", "hash", "s", "sso",
];

static SHAPES: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"(?x)
        (?-u:eyJ[\w-]{8,}\.[\w-]{4,}(?:\.[\w-]*){1,3}
        | gh[opusr]_\w{20,} | github_pat_\w{20,} | glpat-[\w-]{16,} | npm_\w{20,} | pypi-[\w-]{20,}
        | [srp]k_(?:live|test)_\w{8,} | whsec_[\w+/=]{16,} | sk-[\w-]{20,} | xox[abeoprs]-[\w-]{8,} | xapp-[\w-]{8,}
        | (?:AKIA|ASIA)[A-Z0-9]{16} | AIza[\w-]{30,} | ya29\.[\w-]{16,} | SG\.[\w-]{16,}\.[\w-]{16,}
        | \d{8,10}:[\w-]{34,})
        | -----BEGIN\ [A-Z\ ]*PRIVATE\ KEY-----[^-]*(?:-----END\ [A-Z\ ]*PRIVATE\ KEY-----)?",
    )
});

static BEARER: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)\b(bearer|basic|digest|negotiate)(\s+)([\w.~+/=:-]{6,})"));

static USER: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s/:@]*:)([^\s/@]+)(@)"));

/// A name followed by `:` or `=`, in text of any kind. The value is read by `value_at`.
static NAME_THEN: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"([\p{L}_][\p{L}\p{N}_.-]{0,63})(\\?["']?[ \t]*(?:=>|[:=])[ \t]*)"#)
});

static ELEMENT: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"<([A-Za-z_][0-9A-Za-z_.:-]{0,63})([^<>]*>)([^<>]{3,})</"));

static CDATA: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r"(?s)<([A-Za-z_][0-9A-Za-z_.:-]{0,63})([^<>]*>\s*<!\[CDATA\[)(.*?)(\]\]>\s*</)")
});

static TAG: LazyLock<Regex> = LazyLock::new(|| pattern(r"<[A-Za-z][^<>]*>"));
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"([\p{L}_:][\p{L}\p{N}_:.-]*)\s*=\s*("[^"]*"|'[^']*'|[^\s"'<>/=]+)"#)
});

fn pattern(text: &str) -> Regex {
    Regex::new(text).expect("a pattern of this file, which every test uses")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Header,
    Form,
    Text,
}

fn is_secret_name(name: &str, value: &str, place: Place) -> bool {
    let plain: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|letter| letter.to_ascii_lowercase())
        .collect();
    if WHOLE_NAMES.contains(&plain.as_str()) || NAMES.iter().any(|secret| plain.contains(secret)) {
        // Sizes and flags such as `max_tokens: 100` are no secrets, but a PIN is a number too.
        return !(plain.contains("tokens")
            && !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_digit()));
    }
    if plain.replace("author", "").contains("auth") && place != Place::Text
        || plain.contains("authorization")
    {
        return true;
    }
    match place {
        Place::Header => plain.ends_with("key") && !plain.starts_with("secwebsocket"),
        Place::Form => {
            IN_FORMS.contains(&plain.as_str()) || plain.ends_with("key") && looks_random(value)
        }
        Place::Text => {
            (plain.ends_with("key") || IN_FORMS.contains(&plain.as_str())) && looks_random(value)
        }
    }
}

/// Whether a value looks like it was drawn and not written.
fn looks_random(value: &str) -> bool {
    value.len() >= 16
        && value.bytes().any(|byte| byte.is_ascii_digit())
        && value.bytes().any(|byte| byte.is_ascii_alphabetic())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_+/=.~%".contains(&byte))
}

fn is_uuid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
        && parts
            .iter()
            .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// What is known of a number of messages that leave together.
#[derive(Debug, Default)]
pub struct Redactor {
    numbers: HashMap<String, usize>,
    /// The values that are looked for in every other place too.
    everywhere: HashSet<String>,
    finder: Option<(AhoCorasick, Vec<usize>)>,
    /// How many values were replaced.
    pub hidden: usize,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the second round, in which nothing new is learned for other places.
    pub fn settle(&mut self) {
        let mut patterns: Vec<(String, usize)> = Vec::new();
        for (value, number) in self
            .numbers
            .iter()
            .filter(|(value, _)| value.len() >= SHORTEST && self.everywhere.contains(*value))
        {
            patterns.push((value.clone(), *number));
            for other in [percent(value), value.replace('/', "\\/")] {
                if other != *value {
                    patterns.push((other, *number));
                }
            }
        }
        let numbers = patterns.iter().map(|(_, number)| *number).collect();
        let finder = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns.iter().map(|(value, _)| value));
        self.finder = finder.ok().map(|finder| (finder, numbers));
        self.hidden = 0;
    }

    /// Hides a value that belongs to the name of a secret, wherever else it stands too.
    fn hide(&mut self, value: &str) -> String {
        let hidden = self.hide_in_place(value);
        let value = value.trim();
        if !hidden.is_empty() && hidden != value {
            self.everywhere.insert(value.to_owned());
            self.everywhere.insert(unpercent(value));
        }
        hidden
    }

    /// Hides a value in its own place, and elsewhere only when it was drawn and is not a word.
    fn hide_in_place(&mut self, value: &str) -> String {
        let hidden = self.number_of(value);
        let value = value.trim();
        if hidden != value && (looks_random(value) || value.len() >= LONG) {
            self.everywhere.insert(value.to_owned());
            self.everywhere.insert(unpercent(value));
        }
        hidden
    }

    /// The value of a cookie: everywhere when its name is that of a secret, else where it stands.
    fn cookie(&mut self, name: &str, value: &str) -> String {
        // The quotes belong to the cookie and not to the value that stands in other places.
        let trimmed = value.trim();
        let (quote, inner) = match trimmed
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        {
            Some(inner) => ("\"", inner),
            None => ("", trimmed),
        };
        let hidden = if is_secret_name(name.trim(), inner, Place::Text) {
            self.hide(inner)
        } else {
            self.hide_in_place(inner)
        };
        format!("{quote}{hidden}{quote}")
    }

    fn number_of(&mut self, value: &str) -> String {
        let value = value.trim();
        if value.is_empty() || value.starts_with("[hidden ") {
            return value.to_owned();
        }
        let next = self.numbers.len() + 1;
        let number = *self.numbers.entry(value.to_owned()).or_insert(next);
        let plain = unpercent(value);
        if plain != value {
            self.numbers.entry(plain).or_insert(number);
        }
        self.hidden += 1;
        format!("[hidden {number}]")
    }

    /// Replaces what is known from other places, and what has the shape of a token.
    fn known(&mut self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        let mut found = 0;
        if let Some((finder, numbers)) = &self.finder {
            for part in finder.find_iter(text) {
                let (start, end) = (part.start(), part.end());
                if is_structure(text, start, end) {
                    continue;
                }
                out.push_str(&text[at..start]);
                let number = numbers[part.pattern().as_usize()];
                // A bare number in JSON has to stay one value.
                let bare = text[start..end].bytes().all(|byte| byte.is_ascii_digit())
                    && follows(&text[..start], b":[,")
                    && follows_after(&text[end..], b",}]");
                let quote = if bare { "\"" } else { "" };
                out.push_str(quote);
                out.push_str("[hidden ");
                out.push_str(&number.to_string());
                out.push(']');
                out.push_str(quote);
                at = end;
                found += 1;
            }
        }
        out.push_str(&text[at..]);
        self.hidden += found;
        let shaped = SHAPES
            .replace_all(&out, |found: &Captures<'_>| self.hide(&found[0]))
            .into_owned();
        let bearer = BEARER.replace_all(&shaped, |found: &Captures<'_>| {
            format!("{}{}{}", &found[1], &found[2], self.hide(&found[3]))
        });
        let bearer = bearer.into_owned();
        if !bearer.contains("://") {
            return bearer;
        }
        USER.replace_all(&bearer, |found: &Captures<'_>| {
            format!("{}{}{}", &found[1], self.hide(&found[2]), &found[3])
        })
        .into_owned()
    }

    /// The value of a header.
    pub fn header(&mut self, name: &str, value: &str) -> String {
        let lower = name.to_ascii_lowercase();
        let hidden = match lower.as_str() {
            "cookie" => {
                let pairs = split_outside_quotes(value).into_iter().map(|pair| {
                    match pair.split_once('=') {
                        Some((name, value)) => format!("{name}={}", self.cookie(name, value)),
                        None => self.hide_in_place(pair),
                    }
                });
                pairs.collect::<Vec<_>>().join(";")
            }
            "set-cookie" => {
                let pair = split_outside_quotes(value)[0];
                let rest = &value[pair.len()..];
                match pair.split_once('=') {
                    Some((name, value)) => format!("{name}={}{rest}", self.cookie(name, value)),
                    None => format!("{}{rest}", self.hide_in_place(pair)),
                }
            }
            "authorization" | "proxy-authorization" => {
                let (scheme, rest) = value.split_once(' ').unwrap_or(("", value));
                if scheme.eq_ignore_ascii_case("basic")
                    && let Some(password) = STANDARD.decode(rest.trim()).ok().and_then(|pair| {
                        String::from_utf8(pair)
                            .ok()?
                            .split_once(':')
                            .map(|(_, password)| password.to_owned())
                    })
                {
                    self.hide(&password);
                    self.hidden -= usize::from(!password.is_empty());
                }
                let space = if scheme.is_empty() { "" } else { " " };
                format!("{scheme}{space}{}", self.hide(rest))
            }
            ":path" | "referer" | "location" | "content-location" | "origin" | "link"
            | "refresh" => self.url(value),
            // Browsers cannot set another header here, so a token travels as the name of a protocol.
            "sec-websocket-protocol" if value.contains(',') => {
                let carries = value.to_ascii_lowercase();
                let carries = ["bearer", "token", "auth", "jwt"]
                    .iter()
                    .any(|word| carries.contains(word));
                let parts = value.split(',').map(|part| {
                    let word = part.trim();
                    let digits = word.bytes().any(|byte| byte.is_ascii_digit());
                    if looks_random(word) || carries && digits && word.len() >= SHORTEST {
                        part.replace(word, &self.hide(word))
                    } else {
                        part.to_owned()
                    }
                });
                parts.collect::<Vec<_>>().join(",")
            }
            _ if lower.starts_with(':') || lower == "sec-websocket-key" => value.to_owned(),
            _ if is_secret_name(&lower, value, Place::Header) => self.hide(value),
            _ => value.to_owned(),
        };
        if matches!(lower.as_str(), "host" | ":authority") {
            return hidden;
        }
        self.known(&hidden)
    }

    pub fn fields(&mut self, fields: &Fields) -> Fields {
        let hide = |field: &Field| {
            let name = String::from_utf8_lossy(&field.name).into_owned();
            let value = self.header(&name, &String::from_utf8_lossy(&field.value));
            Field::new(name, value)
        };
        Fields(fields.0.iter().map(hide).collect())
    }

    /// An address or a part of it.
    pub fn url(&mut self, url: &str) -> String {
        let end = url.find(['?', '#']).unwrap_or(url.len());
        let start = url.find("://").map_or(0, |at| at + 3);
        let from = url[start.min(end)..end]
            .find('/')
            .map_or(end, |at| start + at);
        let mut out = url[..from].to_owned();
        let parts = url[from..end].split('/').map(|part| {
            let secret =
                part.len() >= 20 && !part.contains('.') && looks_random(part) && !is_uuid(part);
            if secret {
                self.hide(part)
            } else {
                part.to_owned()
            }
        });
        out.push_str(&parts.collect::<Vec<_>>().join("/"));
        let mut rest = &url[end..];
        while let Some(sign) = rest.chars().next() {
            out.push(sign);
            rest = &rest[1..];
            let next = if sign == '?' {
                rest.find('#').unwrap_or(rest.len())
            } else {
                rest.len()
            };
            out.push_str(&self.form(&rest[..next]));
            rest = &rest[next..];
        }
        self.known(&out)
    }

    /// Pairs as in a query or a form.
    pub fn form(&mut self, text: &str) -> String {
        let pairs = text.split('&').map(|pair| match pair.split_once('=') {
            Some((name, value)) => format!("{name}={}", self.pair(name, value)),
            None => pair.to_owned(),
        });
        pairs.collect::<Vec<_>>().join("&")
    }

    /// The value of one pair of a query or a form.
    pub fn pair(&mut self, name: &str, value: &str) -> String {
        if is_secret_name(&unpercent(name), value, Place::Form) {
            self.hide(value)
        } else if value.contains(['{', '[']) || value.contains("%7B") || value.contains("%7b") {
            let plain = unpercent(&value.replace('+', " "));
            let hidden = if crate::json::is_whole(plain.as_bytes()) {
                self.json(&plain)
            } else {
                self.text(&plain)
            };
            if hidden == plain {
                value.to_owned()
            } else {
                percent(&hidden)
            }
        } else if value.contains("%3D") || value.contains("%3d") {
            // An address inside an address, with a query of its own.
            let plain = unpercent(value);
            let hidden = self.url(&plain);
            if hidden == plain {
                value.to_owned()
            } else {
                percent(&hidden)
            }
        } else {
            value.to_owned()
        }
    }

    /// A body, or nothing when it cannot be searched.
    pub fn body(&mut self, media: &Media, body: &[u8]) -> Option<String> {
        let text = || String::from_utf8_lossy(body);
        let hidden = match media {
            Media::Empty => return Some(String::new()),
            Media::Json => self.json(&text()),
            // Programs such as curl call everything a form.
            Media::Form if crate::json::is_whole(body) => self.json(&text()),
            Media::Form
                if body.iter().any(|byte| {
                    byte.is_ascii_whitespace() || matches!(byte, b'"' | b'<' | b'{')
                }) =>
            {
                let hidden = self.form(&text());
                self.text(&hidden)
            }
            Media::Form => self.form(&text()),
            Media::Multipart(boundary) => self.multipart(&text(), boundary)?,
            Media::Text("script" | "css") => self.pairs(&text(), true),
            Media::Text("csv") => self.csv(&text()),
            Media::Text(_) => self.text(&text()),
            Media::Image(_) | Media::Grpc | Media::Protobuf | Media::Binary => return None,
        };
        Some(self.known(&hidden))
    }

    /// Every name that holds a secret, wherever it stands, with the value that follows it.
    fn pairs(&mut self, text: &str, quoted_only: bool) -> String {
        if !text.contains([':', '=']) {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for found in NAME_THEN.captures_iter(text) {
            let (name, whole) = (&found[1], found.get(0).map_or(0..0, |whole| whole.range()));
            // Inside a value that was hidden already.
            if whole.start < last {
                continue;
            }
            // Most names are no secret, and then the value is not looked for at all.
            if !is_secret_name(name, SAMPLE, Place::Text) {
                continue;
            }
            let Some((start, end, cut)) = value_at(text, whole.end, quoted_only) else {
                continue;
            };
            let value = &text[start..end];
            // A value that cannot be read for certain is hidden to the end of its line.
            if is_secret_name(name, value, Place::Text)
                || cut && is_secret_name(name, "", Place::Text)
            {
                out.push_str(&text[last..start]);
                out.push_str(&self.hide(value));
                last = end;
            }
        }
        out.push_str(&text[last..]);
        out
    }

    /// Attributes of tags, where a name or key says what the value is.
    fn tags(&mut self, text: &str) -> String {
        TAG.replace_all(text, |found: &Captures<'_>| {
            let tag = &found[0];
            let unquoted = |value: &str| value.trim_matches(['"', '\'']).to_owned();
            let attributes: Vec<_> = ATTRIBUTE
                .captures_iter(tag)
                .map(|found| (found[1].to_ascii_lowercase(), unquoted(&found[2])))
                .collect();
            let says = attributes.iter().any(|(name, value)| {
                matches!(name.as_str(), "name" | "id" | "property" | "key")
                    && is_secret_name(value, "", Place::Form)
                    || name == "type" && value.eq_ignore_ascii_case("password")
            });
            ATTRIBUTE
                .replace_all(tag, |found: &Captures<'_>| {
                    let value = unquoted(&found[2]);
                    let is_value =
                        matches!(found[1].to_ascii_lowercase().as_str(), "value" | "content");
                    if (says && is_value) || is_secret_name(&found[1], &value, Place::Text) {
                        let quote = &found[2][..1];
                        let quote = if matches!(quote, "\"" | "'") {
                            quote
                        } else {
                            ""
                        };
                        format!("{}={quote}{}{quote}", &found[1], self.hide(&value))
                    } else {
                        found[0].to_owned()
                    }
                })
                .into_owned()
        })
        .into_owned()
    }

    fn text(&mut self, text: &str) -> String {
        let text = self.tags(text);
        let text = CDATA.replace_all(&text, |found: &Captures<'_>| {
            if is_secret_name(&found[1], &found[3], Place::Text) {
                format!(
                    "<{}{}{}{}",
                    &found[1],
                    &found[2],
                    self.hide(&found[3]),
                    &found[4]
                )
            } else {
                found[0].to_owned()
            }
        });
        let text = ELEMENT.replace_all(&text, |found: &Captures<'_>| {
            if is_secret_name(&found[1], &found[3], Place::Text) {
                format!("<{}{}{}</", &found[1], &found[2], self.hide(&found[3]))
            } else {
                found[0].to_owned()
            }
        });
        let text = text.into_owned();
        self.pairs(&text, false)
    }

    /// Columns with the name of a secret. A row that does not fit the header is hidden from there.
    fn csv(&mut self, text: &str) -> String {
        let header_end = text.find('\n').map_or(text.len(), |at| at + 1);
        let header = &text[..header_end];
        let delimiter = [',', ';', '\t', '|']
            .into_iter()
            .max_by_key(|sign| header.matches(*sign).count())
            .unwrap_or(',');
        let columns = cells(header.trim_end_matches(['\r', '\n']), delimiter);
        let secret: Vec<usize> = columns
            .iter()
            .enumerate()
            .filter(|(_, (start, end))| {
                let name = header[*start..*end].trim_matches('"');
                is_secret_name(name, "", Place::Text)
            })
            .map(|(at, _)| at)
            .collect();
        let Some(first) = secret.first().copied() else {
            return self.text(text);
        };
        let mut out = String::from(header);
        for row in text[header_end..].split_inclusive('\n') {
            let body = row.trim_end_matches(['\r', '\n']);
            let ends = &row[body.len()..];
            let found = cells(body, delimiter);
            let mut line = String::new();
            let mut done = 0;
            if found.len() == columns.len() {
                for &at in &secret {
                    let (start, end) = found[at];
                    let cell = &body[start..end];
                    let inner = cell
                        .strip_prefix('"')
                        .and_then(|cell| cell.strip_suffix('"'));
                    let shown = self.hide(inner.unwrap_or(cell));
                    let quote = if inner.is_some() { "\"" } else { "" };
                    line.push_str(&body[done..start]);
                    line.push_str(quote);
                    line.push_str(&shown);
                    line.push_str(quote);
                    done = end;
                }
            } else if let Some((start, _)) = found.get(first) {
                line.push_str(&body[..*start]);
                line.push_str(&self.hide(&body[*start..]));
                done = body.len();
            }
            line.push_str(&body[done..]);
            out.push_str(&line);
            out.push_str(ends);
        }
        self.text(&out)
    }

    /// A text inside JSON, which can hold JSON, an address or lines of its own. The text as JSON
    /// when something in it was hidden.
    fn inside(&mut self, value: &str) -> Option<String> {
        if !value.contains([':', '=', '?', '{', '%']) {
            return None;
        }
        let hidden = if value.trim_start().starts_with(['{', '[']) {
            self.json(value)
        } else if value.contains(['?', '%']) {
            let hidden = self.url(value);
            self.text(&hidden)
        } else {
            self.text(value)
        };
        (hidden != value)
            .then(|| serde_json::to_string(&hidden).ok())
            .flatten()
    }

    fn json(&mut self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        // For every open object or list, whether everything in it is secret, whether its `value`
        // is, because of the `name` before it or after it, and the text before in a list.
        let named = named_objects(text);
        let mut objects = 0;
        let mut open: Vec<Frame> = Vec::new();
        let is_secret = |name: &str, value: &str, open: &[Frame]| {
            is_secret_name(name, value, Place::Text)
                || name.eq_ignore_ascii_case("value")
                    && open.last().is_some_and(|last| last.value_secret)
        };
        let mut name: Option<String> = None;
        let mut tokens = Tokens::new(bytes).peekable();
        let mut last = 0;
        while let Some((token, range)) = tokens.next() {
            last = range.end;
            let inside = open.last().is_some_and(|last| last.all);
            match token {
                Token::Open(kind) => {
                    let secret = name.take().is_some_and(|name| is_secret(&name, "", &open));
                    let listed = open
                        .last()
                        .and_then(|last| last.before.clone())
                        .is_some_and(|before| is_secret_name(&before, "", Place::Header));
                    open.push(Frame {
                        all: inside || secret || listed,
                        value_secret: named.get(objects).is_some_and(|one| one.0),
                        pair: named.get(objects).is_some_and(|one| one.1 == 2),
                        kind,
                        before: None,
                    });
                    objects += 1;
                }
                Token::Close(_) => _ = open.pop(),
                Token::Comma => name = None,
                Token::Colon => {}
                Token::Text | Token::Word => {
                    let raw = &text[range.clone()];
                    if token == Token::Text && matches!(tokens.peek(), Some((Token::Colon, _))) {
                        name = Some(
                            serde_json::from_str(raw)
                                .unwrap_or_else(|_| raw.trim_matches('"').to_owned()),
                        );
                        continue;
                    }
                    let value: Cow<'_, str> = match token {
                        Token::Text => {
                            serde_json::from_str::<String>(raw).map_or(raw.into(), Into::into)
                        }
                        _ => raw.into(),
                    };
                    let name = name.take();
                    // A list that holds a name and then its value, as in `["Authorization","x"]`.
                    let listed = open.last().is_some_and(|last| last.names(&value));
                    if let Some(frame) = open.last_mut().filter(|frame| frame.kind == b'[') {
                        frame.before = (token == Token::Text).then(|| value.to_string());
                    }
                    let secret = listed
                        || name
                            .as_ref()
                            .is_some_and(|name| is_secret(name, &value, &open));
                    if name.is_some_and(|name| matches!(name.as_str(), "name" | "key" | "id"))
                        && let Some(last) = open.last_mut()
                    {
                        last.value_secret |= is_secret_name(&value, "", Place::Text);
                    }
                    if (inside || secret) && !matches!(raw, "null" | "true" | "false" | "\"\"") {
                        out.push_str(&text[done..range.start]);
                        out.push('"');
                        out.push_str(&self.hide(&value));
                        out.push('"');
                        done = range.end;
                    } else if token == Token::Text
                        && let Some(quoted) = self.inside(&value)
                    {
                        out.push_str(&text[done..range.start]);
                        out.push_str(&quoted);
                        done = range.end;
                    }
                }
            }
        }
        if last < text.trim_end().len() {
            // Damaged or cut off: the rest is searched as text.
            out.push_str(&text[done..last]);
            let rest = &text[last..];
            let secret = open.last().is_some_and(|last| last.all)
                || name.is_some_and(|name| is_secret(&name, rest, &open));
            out.push_str(&if secret {
                self.hide(rest)
            } else {
                self.text(rest)
            });
        } else {
            out.push_str(&text[done..]);
        }
        out
    }

    /// Every part by its own name and type. Nothing when a part is a file that cannot be searched.
    fn multipart(&mut self, text: &str, boundary: &str) -> Option<String> {
        let mark = format!("--{boundary}");
        let mut out = Vec::new();
        for part in text.split(&mark) {
            let Some((head, content)) = part.split_once("\r\n\r\n") else {
                out.push(part.to_owned());
                continue;
            };
            if content.contains(['\0', '\u{fffd}']) {
                return None;
            }
            let name = crate::media::parameter(head, "name").unwrap_or_default();
            let value = content.strip_suffix("\r\n").unwrap_or(content);
            let end = &content[value.len()..];
            let hidden = if is_secret_name(&name, value, Place::Form) {
                self.hide(value)
            } else if crate::json::is_whole(value.as_bytes()) {
                self.json(value)
            } else {
                self.text(value)
            };
            out.push(format!("{head}\r\n\r\n{hidden}{end}"));
        }
        Some(out.join(&mark))
    }
}

#[derive(Debug)]
struct Frame {
    all: bool,
    /// Whether the `value` of this object is a secret, by a `name` before or after it.
    value_secret: bool,
    kind: u8,
    /// A list of exactly two: a name and its value.
    pair: bool,
    before: Option<String>,
}

impl Frame {
    /// Whether the text before in a list is the name of a secret that this value belongs to.
    fn names(&self, value: &str) -> bool {
        let before = self.before.as_deref();
        self.kind == b'['
            && self.pair
            && before.is_some_and(|before| is_secret_name(before, value, Place::Header))
    }
}

/// For every object in the order it opens, whether it has a `name`, `key` or `id` with the name of
/// a secret, wherever that stands in it.
fn named_objects(text: &str) -> Vec<(bool, usize)> {
    let mut found: Vec<(bool, usize)> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut key: Option<String> = None;
    let mut tokens = Tokens::new(text.as_bytes()).peekable();
    while let Some((token, range)) = tokens.next() {
        match token {
            Token::Open(_) => {
                if let Some(parent) = stack.last() {
                    found[*parent].1 += 1;
                }
                found.push((false, 0));
                stack.push(found.len() - 1);
                key = None;
            }
            Token::Close(_) => _ = stack.pop(),
            Token::Comma => key = None,
            Token::Colon => {}
            Token::Text | Token::Word => {
                let raw = &text[range];
                let decoded = serde_json::from_str::<String>(raw).unwrap_or_default();
                if token == Token::Text && matches!(tokens.peek(), Some((Token::Colon, _))) {
                    key = Some(decoded);
                } else if let Some(at) = stack.last() {
                    found[*at].1 += 1;
                    if let Some(key) = key.take()
                        && matches!(key.as_str(), "name" | "key" | "id")
                        && token == Token::Text
                        && is_secret_name(&decoded, "", Place::Text)
                    {
                        found[*at].0 = true;
                    }
                }
            }
        }
    }
    found
}

/// Whether the last sign before a place, white space left out, is one of these.
fn follows(before: &str, signs: &[u8]) -> bool {
    before
        .trim_end()
        .bytes()
        .next_back()
        .is_some_and(|sign| signs.contains(&sign))
}

/// Whether the first sign after a place, white space left out, is one of these.
fn follows_after(after: &str, signs: &[u8]) -> bool {
    after
        .trim_start()
        .bytes()
        .next()
        .is_some_and(|sign| signs.contains(&sign))
}

/// Whether a place is part of the structure of a text and not a value: the scheme, host or port
/// of an address, or the name of a field. Those are never replaced by value.
fn is_structure(text: &str, start: usize, end: usize) -> bool {
    let (before, after) = (&text[..start], &text[end..]);
    if after.starts_with("://") {
        return true;
    }
    // A host is not long, so only the end of what is before is looked at.
    let mut from = before.len().saturating_sub(300);
    while !before.is_char_boundary(from) {
        from += 1;
    }
    let near = &before[from..];
    if let Some(at) = near.rfind("://")
        && !near[at + 3..].contains(|sign: char| {
            sign.is_whitespace() || matches!(sign, '/' | '?' | '#' | '"' | '\'' | '<' | '>' | '\\')
        })
    {
        return true;
    }
    let quoted = ['"', '\''].iter().any(|quote| {
        before.ends_with(*quote) && after.starts_with(*quote) && follows_after(&after[1..], b":")
    });
    let before_name =
        before.is_empty() || before.ends_with(char::is_whitespace) || follows(before, b"&?{,;<");
    quoted || before_name && after.starts_with('=')
}

/// Splits at semicolons that are not inside quotes.
fn split_outside_quotes(text: &str) -> Vec<&str> {
    let (mut parts, mut from, mut quoted, mut skip) = (Vec::new(), 0, false, false);
    for (at, sign) in text.char_indices() {
        match sign {
            _ if skip => skip = false,
            '\\' if quoted => skip = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                parts.push(&text[from..at]);
                from = at + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[from..]);
    parts
}

/// The places of the cells of one row, where a quoted cell may hold the delimiter.
fn cells(row: &str, delimiter: char) -> Vec<(usize, usize)> {
    let (mut found, mut from, mut quoted) = (Vec::new(), 0, false);
    for (at, sign) in row.char_indices() {
        if sign == '"' {
            quoted = !quoted;
        } else if sign == delimiter && !quoted {
            found.push((from, at));
            from = at + sign.len_utf8();
        }
    }
    found.push((from, row.len()));
    found
}

/// Where the value after a name stands. `true` when a quote was opened and not closed, so that the
/// value is the rest of the line.
fn value_at(text: &str, at: usize, quoted_only: bool) -> Option<(usize, usize, bool)> {
    let rest = &text[at..];
    let escaped = rest.starts_with("\\\"") || rest.starts_with("\\'");
    let open = if escaped {
        2
    } else {
        usize::from(rest.starts_with(['"', '\'', '`']))
    };
    if open == 0 {
        if quoted_only {
            return None;
        }
        let end = rest
            .find(|sign: char| sign.is_whitespace() || "\"'&,;<>\\".contains(sign))
            .unwrap_or(rest.len());
        return (end >= 3).then_some((at, at + end, false));
    }
    let quote = &rest[..open];
    let body = &rest[open..];
    let mut end = None;
    if open == 2 {
        end = body.find(quote);
    } else {
        let mut skip = false;
        for (place, sign) in body.char_indices() {
            if skip {
                skip = false;
            } else if sign == '\\' {
                skip = true;
            } else if rest[..1].starts_with(sign) {
                end = Some(place);
                break;
            } else if sign == '\n' && !rest.starts_with('`') {
                break;
            }
        }
    }
    if let Some(end) = end {
        return Some((at + open, at + open + end, false));
    }
    // Only now is the end of the line needed.
    let line = rest.find('\n').unwrap_or(rest.len());
    (line > open).then_some((at + open, at + line, true))
}

/// Writes a value as it stands in an address.
pub fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            for digit in [byte >> 4, byte & 15] {
                out.push(
                    char::from_digit(u32::from(digit), 16)
                        .unwrap_or('0')
                        .to_ascii_uppercase(),
                );
            }
        }
    }
    out
}

/// Reads a value from an address. What is no code stays as it is.
pub fn unpercent(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let digit = |at: usize| {
            bytes
                .get(at)
                .and_then(|byte| char::from(*byte).to_digit(16))
        };
        match (bytes[at], digit(at + 1), digit(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push(u8::try_from(high * 16 + low).unwrap_or(b'?'));
                at += 3;
            }
            (byte, ..) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn twice(run: impl Fn(&mut Redactor) -> String) -> String {
        let mut redactor = Redactor::new();
        run(&mut redactor);
        redactor.settle();
        run(&mut redactor)
    }

    #[test]
    fn hides_headers_and_keeps_what_helps() {
        for (name, value, hidden) in [
            ("Authorization", "Bearer abcdefgh", "Bearer [hidden 1]"),
            ("authorization", "abcdefgh", "[hidden 1]"),
            (
                "Cookie",
                "theme=dark; sid=abc123",
                "theme=[hidden 1]; sid=[hidden 2]",
            ),
            (
                "Set-Cookie",
                "sid=abc123; Path=/; HttpOnly",
                "sid=[hidden 1]; Path=/; HttpOnly",
            ),
            ("X-Api-Key", "k", "[hidden 1]"),
            ("X-Goog-Api-Key", "k", "[hidden 1]"),
            ("X-Auth", "k", "[hidden 1]"),
            ("X-CSRF-Token", "k", "[hidden 1]"),
            ("Author", "Ann", "Ann"),
            (":authority", "a.test", "a.test"),
            ("Accept", "*/*", "*/*"),
            (
                "Referer",
                "https://a.test/x?token=abc&page=2",
                "https://a.test/x?token=[hidden 1]&page=2",
            ),
            (
                "Location",
                "/cb?code=1234&state=9#access_token=zzz",
                "/cb?code=[hidden 1]&state=[hidden 2]#access_token=[hidden 3]",
            ),
            (
                ":path",
                "/reset/a1b2c3d4e5f6a7b8c9d0e1f2",
                "/reset/[hidden 1]",
            ),
            (
                "Referer",
                "https://a.test/assets/main.a1b2c3d4e5f6a7b8c9d0.js",
                "https://a.test/assets/main.a1b2c3d4e5f6a7b8c9d0.js",
            ),
        ] {
            assert_eq!(
                Redactor::new().header(name, value),
                hidden,
                "{name}: {value}"
            );
        }
    }

    #[test]
    fn hides_the_same_value_everywhere_under_one_number() {
        let hidden = twice(|redactor| {
            let header = redactor.header("Authorization", "Basic YW5uOmh1bnRlcjI5"); // ann:hunter29
            let body = redactor
                .body(
                    &Media::Text("text"),
                    b"hunter29 and YW5uOmh1bnRlcjI5 again, hunter29",
                )
                .unwrap();
            format!("{header}\n{body}")
        });
        assert!(
            !hidden.contains("hunter29") && !hidden.contains("YW5u"),
            "{hidden}"
        );
        let number = hidden
            .split("Basic ")
            .nth(1)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_owned();
        assert_eq!(hidden.matches(&number).count(), 2, "{hidden}");
    }

    #[test]
    fn hides_in_json_without_touching_the_rest() {
        let text = br#"{"user":"ann","password":"p\"w","n":1.50,"max_tokens":100,"tokens":[1,"two"],"code":404,"next":"/x?token=abc","in":"{\"secret\":\"deep\"}","key":"name","api_key":null}"#;
        let hidden = Redactor::new().body(&Media::Json, text).unwrap();
        assert!(crate::json::is_whole(hidden.as_bytes()), "{hidden}");
        assert!(
            hidden.starts_with(
                r#"{"user":"ann","password":"[hidden 1]","n":1.50,"max_tokens":100,"tokens":["#
            ),
            "{hidden}"
        );
        assert!(
            hidden.contains(r#""code":404"#) && hidden.contains(r#""key":"name","api_key":null}"#)
        );
        for gone in ["p\\\"w", "two", "abc", "deep"] {
            assert!(!hidden.contains(gone), "{gone} in {hidden}");
        }
    }

    #[test]
    fn hides_where_the_name_is_somewhere_else() {
        let json = r#"[{"name":"password","value":"NvPw8877"},{"name":"color","value":"blue"},{"key":"api_token","value":["ab12"]}]"#;
        assert_eq!(
            Redactor::new().json(json),
            r#"[{"name":"password","value":"[hidden 1]"},{"name":"color","value":"blue"},{"key":"api_token","value":["[hidden 2]"]}]"#
        );
        for (value, expected) in [
            ("chat, superchat2", "chat, superchat2"),
            ("bearer, wsToken991", "bearer, [hidden 1]"),
            ("v4.k8s.io, 0123456789abcdef0", "v4.k8s.io, [hidden 1]"),
        ] {
            let hidden = Redactor::new().header("Sec-WebSocket-Protocol", value);
            assert_eq!(hidden, expected);
        }
        let telegram = "https://api.test/bot123456789:AAF-9xYzAbCdEfGhIjKlMnOpQrStUvWxYz0/send";
        assert_eq!(
            Redactor::new().url(telegram),
            "https://api.test/bot[hidden 1]/send"
        );
    }

    #[test]
    fn hides_in_every_kind_of_text() {
        let hide =
            |media: Media, text: &str| Redactor::new().body(&media, text.as_bytes()).unwrap();
        for (media, text) in [
            (Media::Form, "user=ann&password=hunter29&x=1"),
            (Media::Form, r#"{"password":"hunter29"}"#),
            (Media::Form, "{\"password\":\"hunter29\"} x"),
            (Media::Form, "<password>hunter29</password>"),
            (
                Media::Form,
                "payload=%7B%22password%22%3A+%22hunter29%22%7D",
            ),
            (Media::Form, r#"payload={"password":"hunter29"}"#),
            (Media::Json, r#"{"password":"hunter29"#),
            (
                Media::Json,
                r#"{"a": ["password", {"client_secret" : "hunter29"}]}"#,
            ),
            (Media::Text("text"), "DB_PASSWORD=hunter29\nx"),
            (Media::Text("text"), "postgres://ann:hunter29@db/x"),
            (
                Media::Text("text"),
                "{\"a\":1}\n{\"password\": \"hunter29\"}",
            ),
            (
                Media::Text("xml"),
                "<a><Password type=\"x\">hunter29</Password></a>",
            ),
            (
                Media::Text("html"),
                "<input type=hidden value=\"hunter29\" name=\"csrf_token\">",
            ),
            (Media::Text("script"), "const apiKey = 'hunter29';"),
            (
                Media::Multipart("b".into()),
                "--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter29\r\n--b--",
            ),
        ] {
            let hidden = hide(media, text);
            let shown = unpercent(&hidden);
            assert!(
                !shown.contains("hunter29") && shown.contains("[hidden 1]"),
                "{hidden}"
            );
        }
        for media in [
            Media::Binary,
            Media::Image("image/png"),
            Media::Protobuf,
            Media::Grpc,
        ] {
            assert_eq!(Redactor::new().body(&media, b"x"), None);
        }
        let file = "--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n\0\r\n--b--";
        assert_eq!(
            Redactor::new().body(&Media::Multipart("b".into()), file.as_bytes()),
            None
        );
    }

    #[test]
    fn finds_a_secret_under_every_name_in_every_place() {
        let names = [
            "password",
            "Passwd",
            "user_password",
            "newPassword",
            "passphrase",
            "pwd",
            "pin",
            "otp",
            "secret",
            "client_secret",
            "token",
            "access_token",
            "refreshToken",
            "id-token",
            "csrf_token",
            "_csrf",
            "xsrf",
            "api_key",
            "apiKey",
            "x-api-key",
            "access_key",
            "private_key",
            "signing-key",
            "credentials",
            "session",
            "session_id",
            "PHPSESSID",
            "jwt",
            "bearer",
            "signature",
            "sig",
            "SAMLResponse",
            "assertion",
            "auth",
            "oauth_verifier_token",
            "authorization",
            "card_number",
            "cvv",
            "cvc",
            "connection_string",
        ];
        let value = "Zq7secretvalue";
        let mut places = 0;
        for name in names {
            let texts = [
                Redactor::new().header(name, value),
                Redactor::new().url(&format!("https://a.test/x?a=1&{name}={value}&b=2")),
                Redactor::new().url(&format!("/x#{name}={value}")),
                Redactor::new()
                    .body(&Media::Form, format!("a=1&{name}={value}").as_bytes())
                    .unwrap(),
                Redactor::new()
                    .body(
                        &Media::Json,
                        format!("{{\"a\":{{\"{name}\":\"{value}\"}}}}").as_bytes(),
                    )
                    .unwrap(),
                Redactor::new()
                    .body(
                        &Media::Json,
                        format!("{{\"{name}\":[\"{value}\"]}}").as_bytes(),
                    )
                    .unwrap(),
                Redactor::new()
                    .body(
                        &Media::Text("html"),
                        format!("<input name='{name}' value='{value}'>").as_bytes(),
                    )
                    .unwrap(),
            ];
            for text in texts {
                assert!(!text.contains(value), "{name}: {text}");
                places += 1;
            }
        }
        assert_eq!(places, names.len() * 7);
    }

    #[test]
    fn finds_tokens_by_their_shape() {
        let filler = "a1B2".repeat(10);
        for (start, length) in [
            ("ghp_", 36),
            ("github_pat_", 40),
            ("sk_live_", 24),
            ("xoxb-", 20),
            ("AIza", 35),
            ("glpat-", 20),
            ("npm_", 36),
        ] {
            let token = format!("{start}{}", &filler[..length]);
            let hidden = Redactor::new()
                .body(
                    &Media::Text("text"),
                    format!("see {token} there").as_bytes(),
                )
                .unwrap();
            assert_eq!(hidden, "see [hidden 1] there");
        }
        let web = format!("eyJ{f}.{f}.{f}", f = &filler[..20]);
        assert_eq!(Redactor::new().known(&web), "[hidden 1]");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        for text in [
            r#"{"id":1,"author":"Ann","keys":["a"],"key":"color","value":"red","total":3}"#,
            r#"{"id":"0b0f6f3e-5f64-4d1c-8a39-111111111111","url":"https://a.test/x"}"#,
        ] {
            assert_eq!(
                Redactor::new().body(&Media::Json, text.as_bytes()).unwrap(),
                text
            );
        }
    }

    #[test]
    fn reads_and_writes_codes() {
        assert_eq!(unpercent("a%20b%zz%4"), "a b%zz%4");
        assert_eq!(percent("a b/\u{e9}"), "a%20b%2F%C3%A9");
        assert_eq!(unpercent(&percent("a b/\u{e9}%")), "a b/\u{e9}%");
    }

    fn hidden_in(media: &Media, text: &str) -> String {
        Redactor::new().body(media, text.as_bytes()).unwrap()
    }

    #[test]
    fn the_review_table_of_secrets_is_hidden() {
        let multi = r#"{"message":"login failed: password=SECa15","line":"token: SECa16"}"#;
        let graphql = r#"{"query":"mutation { login(password: \"SECa18\", token:\"SECa19\") }"}"#;
        for (media, text, secrets) in [
            (
                Media::Text("text"),
                "login: password=SECa01",
                vec!["SECa01"],
            ),
            (
                Media::Text("text"),
                "db:\n  password: SECa02\n",
                vec!["SECa02"],
            ),
            (Media::Json, multi, vec!["SECa15", "SECa16"]),
            (Media::Json, graphql, vec!["SECa18", "SECa19"]),
            (
                Media::Text("xml"),
                "<Secret><![CDATA[SECcdata18]]></Secret>",
                vec!["SECcdata18"],
            ),
            (
                Media::Text("text"),
                "password = 'SECq15 SECtail16'",
                vec!["SECq15", "SECtail16"],
            ),
            (
                Media::Text("html"),
                r#"<input name="password" value="SECa10 SECa11">"#,
                vec!["SECa10", "SECa11"],
            ),
            (
                Media::Text("events"),
                "data: {\"password\":\"SECa08 SECa09\"}\n\n",
                vec!["SECa08", "SECa09"],
            ),
            (
                Media::Text("script"),
                r#"var x = {password:"SECa20 SECa21"};"#,
                vec!["SECa20", "SECa21"],
            ),
            (
                Media::Text("text"),
                r#"password="SECa13;SECa14""#,
                vec!["SECa13", "SECa14"],
            ),
        ] {
            let hidden = hidden_in(&media, text);
            for secret in secrets {
                assert!(!hidden.contains(secret), "{text} became {hidden}");
            }
            assert!(hidden.contains("[hidden "), "{text} became {hidden}");
        }
    }

    #[test]
    fn more_forms_of_a_secret_are_hidden() {
        let multipart = "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nann\r\n--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n--b\r\nContent-Disposition: form-data; name=\"Password\"\r\n\r\nSECm1 SECm2\r\n--b\r\nContent-Disposition: form-data; name=\"x\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\ntoken=SECm3\r\n--b--";
        let nested = r#"{"payload":"{\"inner\":\"{\\\"password\\\":\\\"SECn1\\\"}\"}","also":"{\"token\":\"SECn2\"}"}"#;
        for (media, text, secrets) in [
            (
                Media::Multipart("b".into()),
                multipart,
                vec!["SECm1", "SECm2", "SECm3"],
            ),
            (Media::Json, nested, vec!["SECn1", "SECn2"]),
            (
                Media::Text("xml"),
                r#"<config><add key="Smtp" password="SECx1 SECx2"/><add key="DB_PASSWORD" value="SECx3"/></config>"#,
                vec!["SECx1", "SECx2", "SECx3"],
            ),
            (
                Media::Text("csv"),
                "id,user,password,note\n1,ann,SECc1,hi\n2,\"bo, b\",\"SEC,c2\",yo\n",
                vec!["SECc1", "SEC,c2", "SECc2"],
            ),
            (
                Media::Text("csv"),
                "user;wachtwoord\nann;SECc3\n",
                vec!["SECc3"],
            ),
            (
                Media::Json,
                r#"{"value":"SECj1","name":"DB_PASSWORD","list":[{"value":"SECj2","key":"api_token"}]}"#,
                vec!["SECj1", "SECj2"],
            ),
            (
                Media::Json,
                r#"{"headers":[["Authorization","SECj3"],["Accept","*/*"]],"h":["X-Api-Key","SECj4"]}"#,
                vec!["SECj3", "SECj4"],
            ),
            (
                Media::Text("script"),
                r"$config = ['password' => 'SECarrow1 SECarrow2'];",
                vec!["SECarrow1", "SECarrow2"],
            ),
            (Media::Text("text"), "wachtwoord=SECl1", vec!["SECl1"]),
            (Media::Text("text"), "mot_de_passe: SECl2", vec!["SECl2"]),
            (
                Media::Text("text"),
                "contra\u{73}e\u{f1}a=SECl3&clave=SECl4",
                vec!["SECl3", "SECl4"],
            ),
            (Media::Text("text"), "contrasena: SECl5", vec!["SECl5"]),
            (
                Media::Text("text"),
                "palavra-passe=SECl6 senha=SECl7",
                vec!["SECl6", "SECl7"],
            ),
            (
                Media::Text("text"),
                "{\"mdp\":\"SECl8\",\"kennwort\":\"SECl9\"}",
                vec!["SECl8", "SECl9"],
            ),
            (
                Media::Form,
                "wachtwoord=SECl10&motdepasse=SECl11",
                vec!["SECl10", "SECl11"],
            ),
            (
                Media::Text("text"),
                "password=\"SECu1 until the end of the line\nnext=1",
                vec!["SECu1"],
            ),
            (
                Media::Text("text"),
                "token: 'SECu2 \\' and more",
                vec!["SECu2"],
            ),
        ] {
            let hidden = hidden_in(&media, text);
            for secret in secrets {
                assert!(!hidden.contains(secret), "{text} became {hidden}");
            }
        }
        let hidden = hidden_in(&Media::Text("text"), "password=\"SECu1 end\nnext=1");
        assert!(hidden.ends_with("\nnext=1"), "{hidden}");
    }

    #[test]
    fn secrets_of_headers_in_odd_forms_are_hidden() {
        for (name, value, gone) in [
            (
                "Cookie",
                r#"sid="SECh1; SECh2"; theme=dark"#,
                vec!["SECh1", "SECh2"],
            ),
            (
                "Set-Cookie",
                r#"sid="SECh3; SECh4"; Path=/; HttpOnly"#,
                vec!["SECh3", "SECh4"],
            ),
            ("Cookie", r#"a="b\"SECh5"; c=d"#, vec!["SECh5"]),
            (
                "Referer",
                "https://a.test/page?x=1&password=SECh6&y=2",
                vec!["SECh6"],
            ),
            (
                "Referer",
                "https://a.test/page?next=%2Fa%3Ftoken%3DSECh7",
                vec!["SECh7"],
            ),
            (
                "Referer",
                "https://a.test/page#access_token=SECh8",
                vec!["SECh8"],
            ),
        ] {
            let hidden = Redactor::new().header(name, value);
            for secret in gone {
                assert!(!hidden.contains(secret), "{value} became {hidden}");
            }
        }
        let hidden =
            Redactor::new().header("Set-Cookie", r#"sid="SECh3; SECh4"; Path=/; HttpOnly"#);
        assert!(hidden.ends_with("; Path=/; HttpOnly"), "{hidden}");
    }

    #[test]
    fn words_of_no_secret_stay() {
        for (media, text) in [
            (Media::Text("text"), "the password field is required"),
            (Media::Text("text"), "name: ann\nrole: admin\n"),
            (
                Media::Json,
                r#"{"message":"hello: world","list":["a","b"]}"#,
            ),
            (Media::Text("csv"), "id,user\n1,ann\n"),
            (Media::Text("text"), "password:"),
        ] {
            assert_eq!(hidden_in(&media, text), text);
        }
    }

    #[test]
    fn the_structure_of_a_text_is_never_changed() {
        let secrets = "password=localhost&token=example&pin=1798477349";
        let texts = [
            "http://localhost:9400/ and http://www.example.com/x",
            r#"{"visit":1798477349,"username":"ann","list":[1798477349,"x"]}"#,
            r#"{"required":["email","password","username"]}"#,
            "username=ann&localhost=1",
        ];
        let mut redactor = Redactor::new();
        redactor.body(&Media::Form, secrets.as_bytes()).unwrap();
        redactor.settle();
        let hidden = redactor
            .body(&Media::Text("text"), texts[0].as_bytes())
            .unwrap();
        assert_eq!(hidden, texts[0]);
        let json = redactor.body(&Media::Json, texts[1].as_bytes()).unwrap();
        assert!(crate::json::is_whole(json.as_bytes()), "{json}");
        assert!(json.contains(r#""username":"ann""#), "{json}");
        assert!(json.contains(r#""visit":"[hidden"#), "{json}");
        assert_eq!(
            redactor.body(&Media::Json, texts[2].as_bytes()).unwrap(),
            texts[2]
        );
        assert_eq!(
            redactor.body(&Media::Form, texts[3].as_bytes()).unwrap(),
            texts[3]
        );
    }

    #[test]
    fn ordinary_cookie_values_are_hidden_in_their_own_place_only() {
        let mut redactor = Redactor::new();
        let cookie = redactor.header(
            "Cookie",
            "site=localhost; theme=default; id=4f9a1c0be2d34c7aa1b2",
        );
        assert!(
            !cookie.contains("localhost") && !cookie.contains("default"),
            "{cookie}"
        );
        redactor.settle();
        let text = "export default function at http://localhost/ and 4f9a1c0be2d34c7aa1b2";
        let hidden = redactor
            .body(&Media::Text("text"), text.as_bytes())
            .unwrap();
        assert_eq!(
            hidden,
            "export default function at http://localhost/ and [hidden 3]"
        );
    }

    #[test]
    fn a_cookie_with_the_name_of_a_secret_is_hidden_everywhere() {
        for (header, name, value) in [
            ("Cookie", "sid", "SECses12"),
            ("Cookie", "session", "SEC824193"),
            ("Set-Cookie", "token", "SECtok12"),
            ("Cookie", "auth_token", "SECauth8812"),
            ("Cookie", "session_id", "abcdefghijklmnopqr"),
            ("Cookie", "PHPSESSID", "abcdefghijklmnopqrstuvw"),
        ] {
            let mut redactor = Redactor::new();
            redactor.header(header, &format!("{name}={value}; lang=example"));
            redactor.settle();
            let json = format!(r#"{{"x":"{value}","y":"lang example"}}"#);
            let hidden = redactor.body(&Media::Json, json.as_bytes()).unwrap();
            assert!(!hidden.contains(value), "{name}: {hidden}");
            let text = redactor
                .body(
                    &Media::Text("text"),
                    format!("a {value} b example").as_bytes(),
                )
                .unwrap();
            assert!(
                !text.contains(value) && text.contains("example"),
                "{name}: {text}"
            );
            let path = redactor.url(&format!("https://a.test/{value}?q={value}"));
            assert!(!path.contains(value), "{name}: {path}");
        }
    }

    #[test]
    fn a_cookie_value_in_quotes_is_hidden_everywhere_and_json_stays_json() {
        for header in ["Cookie", "Set-Cookie"] {
            for value in ["SECquo77", "SECquo77abcdefghijklmnopqrs"] {
                let mut redactor = Redactor::new();
                let cookie = redactor.header(header, &format!("sid=\"{value}\"; lang=en"));
                assert!(!cookie.contains(value), "{cookie}");
                redactor.settle();
                let json = format!(r#"{{"id": "{value}", "n": 1}}"#);
                let hidden = redactor.body(&Media::Json, json.as_bytes()).unwrap();
                assert!(crate::json::is_whole(hidden.as_bytes()), "{hidden}");
                assert!(!hidden.contains(value), "{hidden}");
                let text = redactor
                    .body(&Media::Text("text"), format!("Welcome {value}.").as_bytes())
                    .unwrap();
                assert!(!text.contains(value), "{text}");
                let path = redactor.url(&format!("/s/{value}?q={value}"));
                assert!(!path.contains(value), "{path}");
            }
        }
    }

    proptest! {
        #[test]
        fn never_breaks_json(name in "[a-z_]{1,10}|password|token", value in ".*", more in ".*") {
            let text = serde_json::json!({ name: value, "more": more }).to_string();
            let hidden = Redactor::new().body(&Media::Json, text.as_bytes()).unwrap();
            prop_assert!(crate::json::is_whole(hidden.as_bytes()), "{}", hidden);
        }

        #[test]
        fn survives_any_text(text in ".{0,200}") {
            for media in [Media::Json, Media::Form, Media::Text("text"), Media::Text("script"), Media::Text("csv"), Media::Text("html"), Media::Text("xml"), Media::Multipart("a".into())] {
                _ = Redactor::new().body(&media, text.as_bytes());
            }
            _ = Redactor::new().url(&text);
        }
    }
}
