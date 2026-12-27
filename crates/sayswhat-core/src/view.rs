//! Bodies as lines of text that are safe to show.

use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::json;
use crate::media::{Media, UNPACKED, parameter, unpack};
use crate::protobuf;
use crate::redact::unpercent;
use crate::text::visible;

/// A longer line is cut in parts, because no screen lays out a line of megabytes.
const WIDEST: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Form {
    /// Laid out for reading.
    Readable,
    /// As it came, without its coding.
    Plain,
    Bytes,
}

/// A body that is ready to be shown in parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// What it is, in one word.
    pub kind: &'static str,
    text: String,
    lines: Vec<(u32, u32)>,
    pub bytes: usize,
    /// What is missing or wrong.
    pub problem: Option<String>,
}

/// Some lines of a view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Part {
    pub kind: &'static str,
    pub total: usize,
    pub from: usize,
    pub lines: Vec<String>,
    pub bytes: usize,
    pub problem: Option<String>,
}

fn word(media: &Media) -> &'static str {
    match media {
        Media::Empty => "empty",
        Media::Json => "json",
        Media::Form => "form",
        Media::Multipart(_) => "parts",
        Media::Image(_) => "image",
        Media::Grpc => "grpc",
        Media::Protobuf => "protobuf",
        Media::Text(kind) => kind,
        Media::Binary => "binary",
    }
}

impl View {
    /// `packed` holds the codings of the body, and `inner` that of the messages in gRPC.
    pub fn new(body: Vec<u8>, kind: &str, packed: &str, inner: &str, form: Form) -> Self {
        let unpacked = unpack(packed, body, UNPACKED);
        let (bytes, problem) = (unpacked.bytes, unpacked.problem);
        let media = Media::of(kind, &bytes);
        let text = match form {
            Form::Bytes => hex(&bytes),
            Form::Plain => String::from_utf8_lossy(&bytes).into_owned(),
            Form::Readable => match &media {
                Media::Json => json::pretty(&bytes).map_or_else(
                    || String::from_utf8_lossy(&bytes).into_owned(),
                    |text| String::from_utf8_lossy(&text).into_owned(),
                ),
                Media::Form => pairs(&String::from_utf8_lossy(&bytes)),
                Media::Multipart(boundary) => parts(&bytes, boundary),
                Media::Protobuf => protobuf::show(&bytes).unwrap_or_else(|| hex(&bytes)),
                Media::Grpc => protobuf::show_stream(&bytes, inner),
                Media::Image(_) | Media::Binary => hex(&bytes),
                Media::Empty | Media::Text(_) => String::from_utf8_lossy(&bytes).into_owned(),
            },
        };
        Self {
            kind: word(&media),
            lines: lines(&text),
            text,
            bytes: bytes.len(),
            problem,
        }
    }

    pub fn part(&self, from: usize, count: usize) -> Part {
        let from = from.min(self.lines.len());
        let to = (from + count).min(self.lines.len());
        let line =
            |(start, end): &(u32, u32)| visible_line(&self.text[*start as usize..*end as usize]);
        Part {
            kind: self.kind,
            total: self.lines.len(),
            from,
            lines: self.lines[from..to].iter().map(line).collect(),
            bytes: self.bytes,
            problem: self.problem.clone(),
        }
    }

    /// The first line from here on that holds the text, in small letters.
    pub fn find(&self, text: &str, from: usize) -> Option<usize> {
        let count = self.lines.len();
        (0..count).map(|step| (from + step) % count).find(|at| {
            let (start, end) = self.lines[*at];
            self.text[start as usize..end as usize]
                .to_lowercase()
                .contains(text)
        })
    }
}

/// Tabs stay, because they carry the shape of a text.
fn visible_line(line: &str) -> String {
    line.split('\t').map(visible).collect::<Vec<_>>().join("\t")
}

fn lines(text: &str) -> Vec<(u32, u32)> {
    let place = |at: usize| u32::try_from(at).unwrap_or(u32::MAX);
    let mut lines = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let plain = line.strip_suffix('\n').unwrap_or(line);
        let plain = plain.strip_suffix('\r').unwrap_or(plain);
        let mut start = 0;
        while plain.len() - start > WIDEST {
            let mut end = start + WIDEST;
            while !plain.is_char_boundary(end) {
                end -= 1;
            }
            lines.push((place(at + start), place(at + end)));
            start = end;
        }
        lines.push((place(at + start), place(at + plain.len())));
        at += line.len();
    }
    lines
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 5);
    for (at, line) in bytes.chunks(16).enumerate() {
        _ = write!(out, "{:08x} ", at * 16);
        for half in 0..16 {
            if half == 8 {
                out.push(' ');
            }
            match line.get(half) {
                Some(byte) => _ = write!(out, " {byte:02x}"),
                None => out.push_str("   "),
            }
        }
        out.push_str("  ");
        out.extend(line.iter().map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        }));
        out.push('\n');
    }
    out
}

fn pairs(text: &str) -> String {
    let mut out = String::new();
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let plain = |text: &str| visible(&unpercent(&text.replace('+', " "))).into_owned();
        _ = writeln!(out, "{}: {}", plain(name), plain(value));
    }
    out
}

fn parts(bytes: &[u8], boundary: &str) -> String {
    let mark = format!("--{boundary}");
    let mut out = String::new();
    let mut rest = bytes;
    while let Some(at) = find(rest, mark.as_bytes()) {
        rest = &rest[at + mark.len()..];
        if rest.starts_with(b"--") {
            break;
        }
        let end = find(rest, mark.as_bytes()).unwrap_or(rest.len());
        let part = rest[..end].strip_prefix(b"\r\n").unwrap_or(&rest[..end]);
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let Some(split) = find(part, b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&part[..split]);
        let content = &part[split + 4..];
        let of = |name: &str| {
            let line = head
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with(name));
            line.and_then(|line| line.split_once(':'))
                .map_or_default(|(_, value)| value.trim().to_owned())
        };
        let place = of("content-disposition:");
        _ = write!(
            out,
            "{}",
            visible(&parameter(&place, "name").unwrap_or_default())
        );
        if let Some(file) = parameter(&place, "filename") {
            _ = write!(out, " ({})", visible(&file));
        }
        let media = Media::of(&of("content-type:"), content);
        if media.is_text() {
            let text = match media {
                Media::Json => json::pretty(content).unwrap_or_else(|| content.to_vec()),
                _ => content.to_vec(),
            };
            let text = String::from_utf8_lossy(&text).into_owned();
            if text.contains('\n') {
                _ = writeln!(out, ":\n{text}");
            } else {
                _ = writeln!(out, ": {text}");
            }
        } else {
            _ = writeln!(out, ": {} bytes, {}", content.len(), word(&media));
        }
    }
    out
}

fn find(bytes: &[u8], part: &[u8]) -> Option<usize> {
    bytes.windows(part.len()).position(|some| some == part)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn view(kind: &str, body: &[u8], form: Form) -> (&'static str, Vec<String>) {
        let view = View::new(body.to_vec(), kind, "", "", form);
        (view.kind, view.part(0, 1000).lines)
    }

    #[test]
    fn lays_out_what_it_knows() {
        assert_eq!(
            view("application/json", b"{\"a\":[1]}", Form::Readable),
            (
                "json",
                ["{", "  \"a\": [", "    1", "  ]", "}"]
                    .map(String::from)
                    .to_vec()
            )
        );
        assert_eq!(
            view("application/json", b"{\"a\":[1]}", Form::Plain).1,
            ["{\"a\":[1]}"]
        );
        assert_eq!(
            view(
                "application/x-www-form-urlencoded",
                b"a=1+2&b=%1b%5B",
                Form::Readable
            )
            .1,
            ["a: 1 2", "b: \\u{1b}["]
        );
        assert_eq!(
            view("application/protobuf", b"\x08\x01", Form::Readable),
            ("protobuf", vec!["1: 1".into()])
        );
        assert_eq!(
            view("", b"\x00\x01hi", Form::Readable),
            (
                "binary",
                vec!["00000000  00 01 68 69                                       ..hi".into()]
            )
        );
        let parts = b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\ntext\r\n--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"i.png\"\r\n\r\n\x89PNG\r\n\x1a\n\r\n--x--\r\n";
        assert_eq!(
            view("multipart/form-data; boundary=x", parts, Form::Readable).1,
            ["a: text", "f (i.png): 8 bytes, image"]
        );
    }

    #[test]
    fn shows_no_invisible_characters() {
        let text = "a\tb\u{202e}c\x1b[2J\r\nnext";
        assert_eq!(
            view("text/plain", text.as_bytes(), Form::Readable).1,
            ["a\tb\\u{202e}c\\u{1b}[2J", "next"]
        );
    }

    #[test]
    fn cuts_long_lines_and_gives_parts() {
        let text = "\u{e9}".repeat(1200);
        let view = View::new(text.clone().into_bytes(), "", "", "", Form::Readable);
        let all = view.part(0, 10);
        assert_eq!((all.total, all.lines.concat()), (3, text));
        assert_eq!(view.part(2, 10).lines.len(), 1);
        assert_eq!(view.part(99, 10).lines, [] as [String; 0]);
    }

    #[test]
    fn finds_from_a_line_on() {
        let view = View::new(b"One\ntwo\none".to_vec(), "", "", "", Form::Readable);
        assert_eq!(
            (
                view.find("one", 0),
                view.find("one", 1),
                view.find("two", 2),
                view.find("x", 0)
            ),
            (Some(0), Some(2), Some(1), None)
        );
        assert_eq!(
            View::new(Vec::new(), "", "", "", Form::Readable).find("x", 0),
            None
        );
    }

    proptest! {
        #[test]
        fn survives_any_body(body in prop::collection::vec(any::<u8>(), 0..300)) {
            for kind in ["", "application/json", "multipart/form-data; boundary=a", "application/grpc", "application/x-www-form-urlencoded"] {
                for form in [Form::Readable, Form::Plain, Form::Bytes] {
                    let view = View::new(body.clone(), kind, "gzip", "", form);
                    for line in view.part(0, 1000).lines {
                        prop_assert!(line.chars().all(|character| character == '\t' || crate::text::is_visible(character)));
                    }
                }
            }
        }
    }
}
