//! Takes passwords, tokens and cookies out of what leaves the program.
//!
//! It works in two rounds. First everything is read, and every value with the name of a secret is
//! remembered. Then the same is written, where such a value is replaced wherever it stands, also
//! in a place without a name.

use std::borrow::Cow;
use std::collections::HashMap;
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
];

const WHOLE_NAMES: &[&str] = &[
    "pass", "pin", "otp", "totp", "mfa", "cvv", "cvc", "sid", "sig", "auth", "ssn", "iban",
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

/// `name=value`, `name: value` and `"name": "value"` in text of any kind.
static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"([A-Za-z_][0-9A-Za-z_.-]{0,63})(\\?["']?\s*[:=]\s*\\?["']?)([^\s"'&,;<>\\]{3,})"#)
});

/// The same where only a quoted value is one, as in a script.
static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"([A-Za-z_][0-9A-Za-z_.-]{0,63})(["']?\s*[:=]\s*["'`])([^\s"'`<>\\]{3,})"#)
});

static ELEMENT: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"<([A-Za-z_][0-9A-Za-z_.:-]{0,63})([^<>]*>)([^<>]{3,})</"));

/// `<input name="token" value="...">`, with both in any order.
static INPUT: LazyLock<Regex> = LazyLock::new(|| pattern(r"<(?:input|meta)\b[^<>]*>"));
static INPUT_NAME: LazyLock<Regex> =
    LazyLock::new(|| pattern(r#"\b(?:name|id|property)\s*=\s*["']?([\w.:\[\]-]+)"#));
static INPUT_VALUE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r#"(\b(?:value|content)\s*=\s*["']?)([^"'<>\s]{3,})"#));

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
            .filter(|(value, _)| value.len() >= SHORTEST)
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

    fn hide(&mut self, value: &str) -> String {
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
                out.push_str(&text[at..part.start()]);
                out.push_str("[hidden ");
                out.push_str(&numbers[part.pattern().as_usize()].to_string());
                out.push(']');
                at = part.end();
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
                let pairs = value.split(';').map(|pair| match pair.split_once('=') {
                    Some((name, value)) => format!("{name}={}", self.hide(value)),
                    None => self.hide(pair),
                });
                pairs.collect::<Vec<_>>().join(";")
            }
            "set-cookie" => {
                let (pair, rest) = value
                    .split_once(';')
                    .map_or((value, ""), |(pair, _)| (pair, &value[pair.len()..]));
                match pair.split_once('=') {
                    Some((name, value)) => format!("{name}={}{rest}", self.hide(value)),
                    None => format!("{}{rest}", self.hide(pair)),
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
            Media::Text("script" | "css") => self.pairs(&QUOTED, &text()),
            Media::Text(_) => self.text(&text()),
            Media::Image(_) | Media::Grpc | Media::Protobuf | Media::Binary => return None,
        };
        Some(self.known(&hidden))
    }

    fn pairs(&mut self, pattern: &Regex, text: &str) -> String {
        if !text.contains([':', '=']) {
            return text.to_owned();
        }
        let replaced = pattern.replace_all(text, |found: &Captures<'_>| {
            if is_secret_name(&found[1], &found[3], Place::Text) {
                format!("{}{}{}", &found[1], &found[2], self.hide(&found[3]))
            } else {
                found[0].to_owned()
            }
        });
        replaced.into_owned()
    }

    fn text(&mut self, text: &str) -> String {
        let text = INPUT.replace_all(text, |found: &Captures<'_>| {
            let element = &found[0];
            let name = INPUT_NAME
                .captures(element)
                .map_or_default(|name| name[1].to_owned());
            let hide = |value: &Captures<'_>| {
                if is_secret_name(&name, &value[2], Place::Form) {
                    format!("{}{}", &value[1], self.hide(&value[2]))
                } else {
                    value[0].to_owned()
                }
            };
            INPUT_VALUE.replace_all(element, hide).into_owned()
        });
        let text = ELEMENT.replace_all(&text, |found: &Captures<'_>| {
            if is_secret_name(&found[1], &found[3], Place::Text) {
                format!("<{}{}{}</", &found[1], &found[2], self.hide(&found[3]))
            } else {
                found[0].to_owned()
            }
        });
        let text = text.into_owned();
        self.pairs(&ASSIGNED, &text)
    }

    fn json(&mut self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        // For every open object or list, whether everything in it is secret, and whether its
        // `value` is, because of the `name` before it.
        let mut open: Vec<(bool, bool)> = Vec::new();
        let is_secret = |name: &str, value: &str, open: &[(bool, bool)]| {
            is_secret_name(name, value, Place::Text)
                || name.eq_ignore_ascii_case("value") && open.last().is_some_and(|last| last.1)
        };
        let mut name: Option<String> = None;
        let mut tokens = Tokens::new(bytes).peekable();
        let mut last = 0;
        while let Some((token, range)) = tokens.next() {
            last = range.end;
            let inside = open.last().is_some_and(|last| last.0);
            match token {
                Token::Open(_) => {
                    let secret = name.take().is_some_and(|name| is_secret(&name, "", &open));
                    open.push((inside || secret, false));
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
                    let secret = name
                        .as_ref()
                        .is_some_and(|name| is_secret(name, &value, &open));
                    if name.is_some_and(|name| matches!(name.as_str(), "name" | "key" | "id"))
                        && let Some(last) = open.last_mut()
                    {
                        last.1 = is_secret_name(&value, "", Place::Text);
                    }
                    if (inside || secret) && !matches!(raw, "null" | "true" | "false" | "\"\"") {
                        out.push_str(&text[done..range.start]);
                        out.push('"');
                        out.push_str(&self.hide(&value));
                        out.push('"');
                        done = range.end;
                    } else if token == Token::Text
                        && (value.contains('?') || value.contains("%3") || value.contains('{'))
                    {
                        // JSON or an address inside a text.
                        let hidden = if value.trim_start().starts_with(['{', '[']) {
                            self.json(&value)
                        } else {
                            self.url(&value)
                        };
                        if hidden != value
                            && let Ok(quoted) = serde_json::to_string(&hidden)
                        {
                            out.push_str(&text[done..range.start]);
                            out.push_str(&quoted);
                            done = range.end;
                        }
                    }
                }
            }
        }
        if last < text.trim_end().len() {
            // Damaged or cut off: the rest is searched as text.
            out.push_str(&text[done..last]);
            let rest = &text[last..];
            let secret = open.last().is_some_and(|last| last.0)
                || name.is_some_and(|name| is_secret(&name, rest, &open));
            let hidden = if secret {
                self.hide(rest)
            } else {
                self.text(rest)
            };
            out.push_str(&hidden);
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

    proptest! {
        #[test]
        fn never_breaks_json(name in "[a-z_]{1,10}|password|token", value in ".*", more in ".*") {
            let text = serde_json::json!({ name: value, "more": more }).to_string();
            let hidden = Redactor::new().body(&Media::Json, text.as_bytes()).unwrap();
            prop_assert!(crate::json::is_whole(hidden.as_bytes()), "{}", hidden);
        }

        #[test]
        fn survives_any_text(text in ".{0,200}") {
            for media in [Media::Json, Media::Form, Media::Text("text"), Media::Text("script"), Media::Multipart("a".into())] {
                _ = Redactor::new().body(&media, text.as_bytes());
            }
            _ = Redactor::new().url(&text);
        }
    }
}
