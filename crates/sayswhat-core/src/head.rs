//! Reads the head of an HTTP/1 message and keeps every line as it came.

use bytes::{BufMut, Bytes, BytesMut};

/// The largest head that is read, for a request, an answer and trailers alike.
pub const LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeadError {
    #[error("the head is larger than 256 KB")]
    TooLarge,
    #[error("the first line is not HTTP/1")]
    FirstLine,
    #[error("a header line is not a name and a value")]
    Field,
    #[error("the length of the body is not a number, or is given twice with different values")]
    Length,
    #[error("the last transfer coding of a request is not chunked")]
    Coding,
    #[error("the chunks of the body are damaged")]
    Chunk,
}

/// One header line. `raw` is the line as it came, with its end, or empty for a line made here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    raw: Bytes,
    pub name: Bytes,
    pub value: Bytes,
}

impl Field {
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            raw: Bytes::new(),
            name: name.into(),
            value: value.into(),
        }
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name.as_bytes())
    }

    fn write(&self, out: &mut BytesMut) {
        if self.raw.is_empty() {
            out.put_slice(&self.name);
            out.put_slice(b": ");
            out.put_slice(&self.value);
            out.put_slice(b"\r\n");
        } else {
            out.put_slice(&self.raw);
        }
    }
}

/// Whether a value can be put in a header line without starting another one.
pub fn is_value(value: &[u8]) -> bool {
    !value.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
}

pub fn is_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|byte| is_token(*byte))
}

fn is_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fields(pub Vec<Field>);

impl Fields {
    pub fn get(&self, name: &str) -> Option<&Bytes> {
        self.0
            .iter()
            .find(|field| field.is(name))
            .map(|field| &field.value)
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Bytes> {
        self.0
            .iter()
            .filter(move |field| field.is(name))
            .map(|field| &field.value)
    }

    pub fn text(&self, name: &str) -> String {
        self.get(name)
            .map_or_default(|value| String::from_utf8_lossy(value).into_owned())
    }

    /// Whether a header that holds a list has this word in it.
    pub fn has_word(&self, name: &str, word: &str) -> bool {
        self.all(name).any(|value| {
            value
                .split(|byte| *byte == b',')
                .any(|part| part.trim_ascii().eq_ignore_ascii_case(word.as_bytes()))
        })
    }

    pub fn remove(&mut self, name: &str) {
        self.0.retain(|field| !field.is(name));
    }

    /// Puts the value where the first one with this name was, or at the end.
    pub fn set(&mut self, name: &str, value: impl Into<Bytes>) {
        let at = self.0.iter().position(|field| field.is(name));
        let new = Field::new(
            at.map_or_else(
                || Bytes::copy_from_slice(name.as_bytes()),
                |at| self.0[at].name.clone(),
            ),
            value,
        );
        self.remove(name);
        let at = at.unwrap_or(self.0.len()).min(self.0.len());
        self.0.insert(at, new);
    }
}

/// The first line and the header lines of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The first line without its end.
    pub first: Bytes,
    first_end: Bytes,
    pub fields: Fields,
    end: Bytes,
}

impl Head {
    pub fn new(first: impl Into<Bytes>, fields: Fields) -> Self {
        Self {
            first: first.into(),
            first_end: Bytes::from_static(b"\r\n"),
            fields,
            end: Bytes::from_static(b"\r\n"),
        }
    }

    pub fn to_bytes(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(1024);
        out.put_slice(&self.first);
        out.put_slice(&self.first_end);
        for field in &self.fields.0 {
            field.write(&mut out);
        }
        out.put_slice(&self.end);
        out.freeze()
    }

    /// Takes one head from the front of the buffer, or nothing when it is not complete yet.
    pub fn take(buffer: &mut BytesMut) -> Result<Option<Self>, HeadError> {
        let blank = buffer
            .iter()
            .position(|byte| !matches!(byte, b'\r' | b'\n'))
            .unwrap_or(buffer.len());
        let Some(length) = length(&buffer[blank..]) else {
            return if buffer.len() - blank > LIMIT {
                Err(HeadError::TooLarge)
            } else {
                Ok(None)
            };
        };
        if length > LIMIT {
            return Err(HeadError::TooLarge);
        }
        _ = buffer.split_to(blank);
        let head = buffer.split_to(length).freeze();
        let (first, first_end, mut at) = line(&head, 0);
        let mut fields: Vec<Field> = Vec::new();
        loop {
            let start = at;
            let (text, end, next) = line(&head, at);
            at = next;
            if text.is_empty() {
                return Ok(Some(Self {
                    first,
                    first_end,
                    fields: Fields(fields),
                    end,
                }));
            }
            if matches!(text[0], b' ' | b'\t') {
                let field = fields.last_mut().ok_or(HeadError::Field)?;
                let from = start - field.raw.len();
                field.raw = head.slice(from..next);
                let mut value = BytesMut::from(field.value.as_ref());
                if !value.is_empty() {
                    value.put_u8(b' ');
                }
                value.put_slice(text.trim_ascii());
                field.value = value.freeze();
                continue;
            }
            fields.push(field(&text, head.slice(start..next))?);
        }
    }
}

fn field(text: &Bytes, raw: Bytes) -> Result<Field, HeadError> {
    let colon = text
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(HeadError::Field)?;
    let value = text[colon + 1..].trim_ascii();
    if !is_name(&text[..colon]) || !is_value(value) {
        return Err(HeadError::Field);
    }
    Ok(Field {
        raw,
        name: text.slice(..colon),
        value: text.slice_ref(value),
    })
}

fn length(bytes: &[u8]) -> Option<usize> {
    let mut start = 0;
    loop {
        let end = start + bytes[start..].iter().position(|byte| *byte == b'\n')?;
        if start > 0 && matches!(&bytes[start..end], b"" | b"\r") {
            return Some(end + 1);
        }
        start = end + 1;
    }
}

fn line(head: &Bytes, at: usize) -> (Bytes, Bytes, usize) {
    let end = head[at..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(head.len(), |found| at + found + 1);
    let mut text = end.saturating_sub(1).max(at);
    if text > at && head[text - 1] == b'\r' {
        text -= 1;
    }
    (head.slice(at..text), head.slice(text..end), end)
}

/// Method, target and version of a request line.
pub fn request_line(first: &[u8]) -> Result<(&str, &str, u8), HeadError> {
    let text = std::str::from_utf8(first).map_err(|_| HeadError::FirstLine)?;
    let mut parts = text.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HeadError::FirstLine);
    };
    let minor = match version {
        "HTTP/1.1" => 1,
        "HTTP/1.0" => 0,
        _ => return Err(HeadError::FirstLine),
    };
    if !is_name(method.as_bytes()) || target.is_empty() || target.contains(char::is_control) {
        return Err(HeadError::FirstLine);
    }
    Ok((method, target, minor))
}

/// Status, reason and version of a status line.
pub fn status_line(first: &[u8]) -> Result<(u16, &[u8], u8), HeadError> {
    let minor = match first.get(..9) {
        Some(b"HTTP/1.1 ") => 1,
        Some(b"HTTP/1.0 ") => 0,
        _ => return Err(HeadError::FirstLine),
    };
    let digits = first.get(9..12).ok_or(HeadError::FirstLine)?;
    if !digits.iter().all(u8::is_ascii_digit) || !matches!(first.get(12), None | Some(b' ')) {
        return Err(HeadError::FirstLine);
    }
    let status = digits
        .iter()
        .fold(0, |sum, digit| sum * 10 + u16::from(digit - b'0'));
    Ok((status, first.get(13..).unwrap_or_default(), minor))
}

/// How the end of a body is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Empty,
    Length(u64),
    Chunked,
    Close,
}

impl Framing {
    pub fn of_request(fields: &Fields) -> Result<Self, HeadError> {
        match coded(fields) {
            Some(true) => Ok(Self::Chunked),
            Some(false) => Err(HeadError::Coding),
            None => Ok(content_length(fields)?.map_or(Self::Empty, Self::sized)),
        }
    }

    pub fn of_answer(method: &str, status: u16, fields: &Fields) -> Result<Self, HeadError> {
        if method == "HEAD" || matches!(status, 100..=199 | 204 | 304) {
            return Ok(Self::Empty);
        }
        match coded(fields) {
            Some(true) => Ok(Self::Chunked),
            Some(false) => Ok(Self::Close),
            None => Ok(content_length(fields)?.map_or(Self::Close, Self::sized)),
        }
    }

    fn sized(length: u64) -> Self {
        if length == 0 {
            Self::Empty
        } else {
            Self::Length(length)
        }
    }
}

/// Whether the last transfer coding is chunked, or nothing when there is none.
fn coded(fields: &Fields) -> Option<bool> {
    let last = fields.all("transfer-encoding").last()?;
    let last = last.rsplit(|byte| *byte == b',').next()?;
    Some(last.trim_ascii().eq_ignore_ascii_case(b"chunked"))
}

fn content_length(fields: &Fields) -> Result<Option<u64>, HeadError> {
    let mut found = None;
    for value in fields.all("content-length") {
        for part in value.split(|byte| *byte == b',') {
            let part = part.trim_ascii();
            if part.is_empty() || !part.iter().all(u8::is_ascii_digit) {
                return Err(HeadError::Length);
            }
            let length = std::str::from_utf8(part)
                .ok()
                .and_then(|text| text.parse::<u64>().ok())
                .ok_or(HeadError::Length)?;
            if found.is_some_and(|earlier| earlier != length) {
                return Err(HeadError::Length);
            }
            found = Some(length);
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn take(text: &[u8]) -> Result<Option<Head>, HeadError> {
        Head::take(&mut BytesMut::from(text))
    }

    #[test]
    fn keeps_every_byte_of_an_odd_head() {
        let text = b"GET /a?b=%7e HTTP/1.1\r\nHost:x\r\nX-MiXed:   1  \r\nX-Fold: a\r\n\tb\r\nx-dup: 1\nX-Dup: \xff\r\n\r\n";
        let mut buffer = BytesMut::from(&text[..]);
        buffer.extend_from_slice(b"rest");
        let head = Head::take(&mut buffer).unwrap().unwrap();
        assert_eq!(&buffer[..], b"rest");
        assert_eq!(&head.to_bytes()[..], &text[..]);
        assert_eq!(head.fields.text("x-mixed"), "1");
        assert_eq!(head.fields.text("x-fold"), "a b");
        assert_eq!(head.fields.all("x-dup").count(), 2);
    }

    #[test]
    fn a_change_leaves_the_other_lines_alone() {
        let mut head = take(b"GET / HTTP/1.1\r\nA:  1 \r\nB: 2\r\nb: 3\r\nC:3\r\n\r\n")
            .unwrap()
            .unwrap();
        head.fields.set("b", "new");
        head.fields.set("D", "4");
        head.fields.remove("a");
        assert_eq!(
            &head.to_bytes()[..],
            b"GET / HTTP/1.1\r\nB: new\r\nC:3\r\nD: 4\r\n\r\n"
        );
    }

    #[test]
    fn waits_for_the_end_and_refuses_what_is_too_large() {
        assert_eq!(take(b"GET / HTTP/1.1\r\nHost: x\r\n"), Ok(None));
        let mut large = b"GET / HTTP/1.1\r\nA: ".to_vec();
        large.resize(LIMIT + 10, b'a');
        assert_eq!(take(&large), Err(HeadError::TooLarge));
        large.extend_from_slice(b"\r\n\r\n");
        assert_eq!(take(&large), Err(HeadError::TooLarge));
    }

    #[test]
    fn refuses_lines_that_two_readers_could_read_differently() {
        for line in [
            &b"Host : x"[..],
            b" fold: first",
            b"no colon",
            b": empty",
            b"A: b\rc",
            b"A: \0",
        ] {
            let text = [b"GET / HTTP/1.1\r\n", line, b"\r\n\r\n"].concat();
            assert_eq!(take(&text), Err(HeadError::Field), "{line:?}");
        }
    }

    #[test]
    fn reads_first_lines() {
        assert_eq!(request_line(b"GET /x HTTP/1.0"), Ok(("GET", "/x", 0)));
        for wrong in [
            "GET /x",
            "GET  /x HTTP/1.1",
            "GET /x HTTP/2",
            "G T /x HTTP/1.1",
            "G@ / HTTP/1.1",
        ] {
            assert_eq!(request_line(wrong.as_bytes()), Err(HeadError::FirstLine));
        }
        assert_eq!(
            status_line(b"HTTP/1.1 200 Fine by me"),
            Ok((200, &b"Fine by me"[..], 1))
        );
        assert_eq!(status_line(b"HTTP/1.0 204"), Ok((204, &b""[..], 0)));
        for wrong in ["HTTP/1.1 20", "HTTP/1.1 2000", "HTTP/1.1 abc", "ICY 200 OK"] {
            assert_eq!(status_line(wrong.as_bytes()), Err(HeadError::FirstLine));
        }
    }

    fn fields(lines: &[(&'static str, &'static str)]) -> Fields {
        Fields(
            lines
                .iter()
                .map(|(name, value)| Field::new(*name, *value))
                .collect(),
        )
    }

    #[test]
    fn finds_the_end_of_a_body() {
        let chunked = fields(&[
            ("Transfer-Encoding", "gzip, Chunked"),
            ("Content-Length", "4"),
        ]);
        assert_eq!(Framing::of_request(&chunked), Ok(Framing::Chunked));
        assert_eq!(
            Framing::of_answer("HEAD", 200, &chunked),
            Ok(Framing::Empty)
        );
        assert_eq!(Framing::of_answer("GET", 304, &chunked), Ok(Framing::Empty));
        assert_eq!(
            Framing::of_answer("GET", 200, &fields(&[])),
            Ok(Framing::Close)
        );
        assert_eq!(Framing::of_request(&fields(&[])), Ok(Framing::Empty));
        let twice = fields(&[("content-length", "5, 5"), ("Content-Length", "5")]);
        assert_eq!(Framing::of_request(&twice), Ok(Framing::Length(5)));
        for wrong in ["5, 6", "-1", "+5", "", "0x5", "99999999999999999999999"] {
            let field = Fields(vec![Field::new("Content-Length", wrong)]);
            assert_eq!(
                Framing::of_request(&field),
                Err(HeadError::Length),
                "{wrong}"
            );
        }
        let odd = fields(&[("Transfer-Encoding", "chunked, gzip")]);
        assert_eq!(Framing::of_request(&odd), Err(HeadError::Coding));
        assert_eq!(Framing::of_answer("GET", 200, &odd), Ok(Framing::Close));
    }

    proptest! {
        #[test]
        fn never_changes_what_it_accepts(text in prop::collection::vec(
            prop::sample::select(b"GETa1:, \t\r\n/HP.\0\xff".to_vec()), 0..200)) {
            let mut whole = b"GET / HTTP/1.1\r\n".to_vec();
            whole.extend_from_slice(&text);
            whole.extend_from_slice(b"\r\n\r\n");
            let mut buffer = BytesMut::from(&whole[..]);
            if let Ok(Some(head)) = Head::take(&mut buffer) {
                let mut again = head.to_bytes().to_vec();
                again.extend_from_slice(&buffer);
                prop_assert_eq!(again, whole);
            }
        }
    }
}
