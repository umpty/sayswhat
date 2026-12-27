//! The words in the search field.

use crate::head::Fields;
use crate::media::{Media, unpack};
use crate::traffic::{Exchange, Kind, Source, State, Traffic};

const SEARCHED: usize = 4 * 1024 * 1024;

const KINDS: &[&str] = &[
    "method", "host", "path", "status", "type", "header", "body", "over", "larger", "is",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Test {
    /// In the method or the address.
    Any(String),
    Method(String),
    Host(String),
    Path(String),
    Status(u16, u16),
    Type(String),
    Header(String),
    Body(String),
    /// Milliseconds.
    Over(u32),
    Larger(u64),
    Failed,
    Changed,
    Held,
    Open,
    Socket,
    Repeated,
}

/// A search. Every word has to apply, and one with a minus in front may not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter(Vec<(bool, Test)>);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilterError {
    #[error("{0} is not a status such as 404, 4xx or 200-299")]
    Status(String),
    #[error("{0} is not one of error, changed, held, open, ws, repeated")]
    Is(String),
    #[error("{0} is not a number such as 500 or 2s")]
    Time(String),
    #[error("{0} is not a size such as 500, 20k or 1m")]
    Size(String),
    #[error("{0}: is not a kind of word. Use one of {names}:, or path:{0}: for the text itself", names = KINDS.join(":, "))]
    Kind(String),
}

fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for character in text.chars() {
        match character {
            '"' => quoted = !quoted,
            character if character.is_whitespace() && !quoted => {
                words.push(std::mem::take(&mut word));
            }
            character => word.push(character),
        }
    }
    words.push(word);
    words.retain(|word| !word.is_empty() && word != "-");
    words
}

/// The number of letters to add, take away or replace to get from one word to the other.
fn distance(one: &str, other: &str) -> usize {
    let mut row: Vec<usize> = (0..=other.len()).collect();
    for (at, letter) in one.bytes().enumerate() {
        let mut corner = row[0];
        row[0] = at + 1;
        for (to, wanted) in other.bytes().enumerate() {
            let cost = corner + usize::from(letter != wanted);
            corner = row[to + 1];
            row[to + 1] = cost.min(corner + 1).min(row[to] + 1);
        }
    }
    row[other.len()]
}

/// Whether a word looks like a kind that does not exist. An address with a port is text.
fn is_mistaken(kind: &str, value: &str) -> bool {
    if kind.is_empty()
        || !kind.bytes().all(|letter| letter.is_ascii_lowercase())
        || matches!(kind, "http" | "https" | "ws" | "wss")
    {
        return false;
    }
    let near = |known: &&str| distance(kind, known) <= if known.len() > 4 { 2 } else { 1 };
    !value.bytes().all(|letter| letter.is_ascii_digit()) || KINDS.iter().any(near)
}

fn status(text: &str) -> Option<(u16, u16)> {
    let bytes = text.as_bytes();
    if let [hundred @ b'1'..=b'5', b'x' | b'X', b'x' | b'X'] = bytes {
        let from = u16::from(hundred - b'0') * 100;
        return Some((from, from + 99));
    }
    let (from, to) = text.split_once('-').unwrap_or((text, text));
    let (from, to) = (from.parse().ok()?, to.parse().ok()?);
    (from <= to).then_some((from, to))
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the range is checked before"
)]
fn time(text: &str) -> Option<u32> {
    let (number, factor) = match text {
        text if text.ends_with("ms") => (&text[..text.len() - 2], 1.0),
        text if text.ends_with('s') => (&text[..text.len() - 1], 1000.0),
        text => (text, 1.0),
    };
    let time = number.parse::<f64>().ok()? * factor;
    (0.0..=1e9).contains(&time).then_some(time as u32)
}

/// Reads a size such as `20k`.
pub fn size(text: &str) -> Option<u64> {
    let text = text.to_ascii_lowercase();
    let text = text.strip_suffix('b').unwrap_or(&text);
    let (number, shift) = match text.as_bytes().last()? {
        b'k' => (&text[..text.len() - 1], 10),
        b'm' => (&text[..text.len() - 1], 20),
        b'g' => (&text[..text.len() - 1], 30),
        _ => (text, 0),
    };
    number.parse::<u64>().ok()?.checked_mul(1 << shift)
}

impl Filter {
    pub fn new(text: &str) -> Result<Self, FilterError> {
        let mut tests = Vec::new();
        for word in words(text) {
            let (wanted, plain) = word
                .strip_prefix('-')
                .map_or((true, word.as_str()), |rest| (false, rest));
            let lower = plain.to_lowercase();
            let found = match lower.split_once(':') {
                Some(("method", value)) => Test::Method(value.into()),
                Some(("host", value)) => Test::Host(value.into()),
                Some(("path", value)) => Test::Path(value.into()),
                Some(("type", value)) => Test::Type(value.into()),
                Some(("header", value)) => Test::Header(value.into()),
                Some(("body", value)) => Test::Body(value.into()),
                Some(("status", value)) => {
                    let (from, to) =
                        status(value).ok_or_else(|| FilterError::Status(value.into()))?;
                    Test::Status(from, to)
                }
                Some(("over", value)) => {
                    Test::Over(time(value).ok_or_else(|| FilterError::Time(value.into()))?)
                }
                Some(("larger", value)) => {
                    Test::Larger(size(value).ok_or_else(|| FilterError::Size(value.into()))?)
                }
                Some(("is", value)) => match value {
                    "error" => Test::Failed,
                    "changed" => Test::Changed,
                    "held" => Test::Held,
                    "open" => Test::Open,
                    "ws" => Test::Socket,
                    "repeated" => Test::Repeated,
                    other => return Err(FilterError::Is(other.into())),
                },
                Some((kind, value)) if is_mistaken(kind, value) => {
                    return Err(FilterError::Kind(kind.into()));
                }
                _ => Test::Any(lower),
            };
            tests.push((wanted, found));
        }
        // What has to read from storage comes last, when the rest applies.
        tests.sort_by_key(|(_, test)| matches!(test, Test::Header(_) | Test::Body(_)));
        Ok(Self(tests))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether bodies or headers have to be read, which takes longer.
    pub fn reads(&self) -> bool {
        self.0
            .iter()
            .any(|(_, test)| matches!(test, Test::Header(_) | Test::Body(_)))
    }

    /// Whether an exchange fits, as far as its summary tells.
    pub fn fits(&self, row: &Exchange) -> bool {
        self.0
            .iter()
            .filter(|(_, test)| !matches!(test, Test::Header(_) | Test::Body(_)))
            .all(|(wanted, test)| test.fits(row) == *wanted)
    }

    /// Whether its headers and bodies fit too.
    pub fn fits_stored(&self, row: &Exchange, traffic: &Traffic) -> bool {
        self.0.iter().all(|(wanted, test)| match test {
            Test::Header(text) => in_headers(text, row, traffic) == *wanted,
            Test::Body(text) => in_bodies(text, row, traffic) == *wanted,
            _ => true,
        })
    }
}

impl Test {
    fn fits(&self, row: &Exchange) -> bool {
        match self {
            Self::Any(text) => {
                contains(&row.host, text)
                    || contains(&row.path, text)
                    || contains(&row.method, text)
                    || contains(&row.url(), text)
            }
            Self::Method(text) => row.method.eq_ignore_ascii_case(text),
            Self::Host(text) => contains(&row.host, text),
            Self::Path(text) => contains(&row.path, text),
            Self::Status(from, to) => (*from..=*to).contains(&row.status),
            Self::Type(text) => contains(&row.answer.media, text),
            Self::Over(time) => {
                f64::from(row.times.done.unwrap_or_else(|| row.elapsed())) >= f64::from(*time)
            }
            Self::Larger(size) => row.answer.body.length.max(row.request.body.length) >= *size,
            Self::Failed => matches!(row.state, State::Failed(_)) || row.status >= 400,
            Self::Changed => !row.changed.is_empty(),
            Self::Held => matches!(row.state, State::Held(_)),
            Self::Open => row.is_open(),
            Self::Socket => row.kind == Kind::WebSocket,
            Self::Repeated => row.source == Source::Repeat,
            Self::Header(_) | Self::Body(_) => true,
        }
    }
}

/// Whether `text` holds `part`, which is in small letters.
fn contains(text: &str, part: &str) -> bool {
    if part.is_ascii() {
        let (text, part) = (text.as_bytes(), part.as_bytes());
        part.is_empty()
            || text
                .windows(part.len())
                .any(|some| some.eq_ignore_ascii_case(part))
    } else {
        text.to_lowercase().contains(part)
    }
}

fn in_headers(text: &str, row: &Exchange, traffic: &Traffic) -> bool {
    [&row.request.head, &row.answer.head]
        .into_iter()
        .any(|stored| {
            traffic
                .read(stored, usize::MAX)
                .is_ok_and(|head| contains(&String::from_utf8_lossy(&head), text))
        })
}

fn in_bodies(text: &str, row: &Exchange, traffic: &Traffic) -> bool {
    let found = [&row.request, &row.answer].into_iter().any(|message| {
        if message.body.kept == 0 {
            return false;
        }
        let packed = traffic
            .head(&message.head)
            .map_or_else(|_| Fields::default(), |head| head.fields)
            .text("content-encoding");
        let body = traffic.read(&message.body, SEARCHED).unwrap_or_default();
        let body = unpack(&packed, body, SEARCHED).bytes;
        !matches!(Media::of(&message.media, &body), Media::Image(_))
            && contains(&String::from_utf8_lossy(&body), text)
    });
    found
        || row.frames.iter().any(|frame| {
            traffic
                .read(&frame.body, SEARCHED)
                .is_ok_and(|body| contains(&String::from_utf8_lossy(&body), text))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::Limits;
    use crate::traffic::tests::{start, traffic};

    fn fits(text: &str) -> bool {
        let traffic = traffic(Limits::default());
        let id = traffic.begin(start("/api/Users?id=7"));
        let head = traffic.store(b"GET / HTTP/1.1\r\nX-Special: Yes\r\n\r\n");
        traffic.append(id, b"some WORDS here", |row| Some(&mut row.answer.body));
        traffic.update(id, |row| {
            row.request.head = head;
            row.status = 404;
            row.answer.media = "application/json".into();
            row.finish(State::Done);
            row.times.done = Some(700.0);
        });
        let filter = Filter::new(text).unwrap();
        let row = traffic.get(id).unwrap();
        filter.fits(&row) && filter.fits_stored(&row, &traffic)
    }

    #[test]
    fn finds_by_every_kind_of_word() {
        for yes in [
            "",
            "users",
            "EXAMPLE users",
            "https://example.test/api",
            "get",
            "method:get",
            "host:example",
            "path:/api",
            "status:404",
            "status:4xx",
            "status:400-499",
            "type:json",
            "over:500",
            "over:0.5s",
            "larger:10",
            "is:error",
            "-is:held",
            "header:x-special",
            "\"header:x-special: yes\"",
            "body:words",
            "body:\"some words\"",
            "-body:nothing",
            "-post",
        ] {
            assert!(fits(yes), "{yes}");
        }
        for no in [
            "post",
            "-users",
            "status:200",
            "type:html",
            "over:2s",
            "larger:1k",
            "is:changed",
            "header:x-other",
            "body:nothing",
            "-body:words",
            "is:ws",
        ] {
            assert!(!fits(no), "{no}");
        }
    }

    #[test]
    fn says_what_it_does_not_know() {
        for wrong in [
            "status:abc",
            "is:nice",
            "over:soon",
            "larger:big",
            "over:-1",
            "status:500-400",
            "statuz:500",
            "stat:5xx",
            "code:5xx",
            "-hosts:api",
        ] {
            assert!(Filter::new(wrong).is_err(), "{wrong}");
        }
        for text in [
            "localhost:3000",
            "api.test:x",
            "http:",
            "https://a",
            "/v1/a:b",
            "abc:",
        ] {
            assert!(Filter::new(text).is_ok(), "{text}");
        }
        assert!(Filter::new("  - ").unwrap().is_empty());
        assert!(Filter::new("body:x").unwrap().reads());
    }

    #[test]
    fn reads_sizes() {
        assert_eq!(
            (size("20k"), size("1MB"), size("2g"), size("7")),
            (Some(20_480), Some(1 << 20), Some(2 << 30), Some(7))
        );
        assert_eq!(
            (size(""), size("k"), size("-1"), size("99999999999999999g")),
            (None, None, None, None)
        );
    }
}
