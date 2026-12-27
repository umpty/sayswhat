//! Follows a body to its end without changing it.

use crate::head::{Framing, HeadError, LIMIT};

const EXTENSION: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Length(u64),
    Close,
    Size { digits: u8, size: u64 },
    Extension { size: u64, seen: usize },
    Data(u64),
    DataEnd,
    Trailers,
    Done,
}

/// Knows how much of what arrives belongs to the body, and what in it is content.
#[derive(Debug)]
pub struct Body {
    state: State,
    trailers: Vec<u8>,
}

const SIZE: State = State::Size { digits: 0, size: 0 };

impl Body {
    pub fn new(framing: Framing) -> Self {
        let state = match framing {
            Framing::Empty | Framing::Length(0) => State::Done,
            Framing::Length(length) => State::Length(length),
            Framing::Chunked => SIZE,
            Framing::Close => State::Close,
        };
        Self {
            state,
            trailers: Vec::new(),
        }
    }

    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Whether the body is complete when nothing more comes.
    pub fn may_end(&self) -> bool {
        matches!(self.state, State::Done | State::Close)
    }

    /// The lines after the last chunk, without the empty one that ends them.
    pub fn trailers(&self) -> &[u8] {
        &self.trailers
    }

    /// Reads up to the end of the body, gives the content to `content` and answers how many bytes
    /// belong to the body.
    pub fn feed(
        &mut self,
        bytes: &[u8],
        mut content: impl FnMut(&[u8]),
    ) -> Result<usize, HeadError> {
        let mut at = 0;
        while at < bytes.len() && !self.is_done() {
            let rest = &bytes[at..];
            match &mut self.state {
                State::Done => {}
                State::Close => {
                    content(rest);
                    at = bytes.len();
                }
                State::Length(left) | State::Data(left) => {
                    let some =
                        usize::try_from(*left).map_or(rest.len(), |left| left.min(rest.len()));
                    content(&rest[..some]);
                    at += some;
                    *left -= some as u64;
                    if *left == 0 {
                        self.state = match self.state {
                            State::Data(_) => State::DataEnd,
                            _ => State::Done,
                        };
                    }
                }
                State::Size { digits, size } => {
                    let byte = rest[0];
                    if let Some(digit) = char::from(byte).to_digit(16) {
                        if *digits == 15 {
                            return Err(HeadError::Chunk);
                        }
                        *digits += 1;
                        *size = *size * 16 + u64::from(digit);
                        at += 1;
                    } else if *digits > 0 && matches!(byte, b';' | b' ' | b'\t' | b'\r' | b'\n') {
                        self.state = State::Extension {
                            size: *size,
                            seen: 0,
                        };
                    } else {
                        return Err(HeadError::Chunk);
                    }
                }
                State::Extension { size, seen } => {
                    let end = rest.iter().position(|byte| *byte == b'\n');
                    let some = end.map_or(rest.len(), |end| end + 1);
                    *seen += some;
                    if *seen > EXTENSION {
                        return Err(HeadError::Chunk);
                    }
                    at += some;
                    if end.is_some() {
                        self.state = match *size {
                            0 => State::Trailers,
                            size => State::Data(size),
                        };
                    }
                }
                State::DataEnd => match rest[0] {
                    b'\r' => at += 1,
                    b'\n' => {
                        at += 1;
                        self.state = SIZE;
                    }
                    _ => return Err(HeadError::Chunk),
                },
                State::Trailers => {
                    let end = rest.iter().position(|byte| *byte == b'\n');
                    let some = end.map_or(rest.len(), |end| end + 1);
                    self.trailers.extend_from_slice(&rest[..some]);
                    at += some;
                    if self.trailers.len() > LIMIT {
                        return Err(HeadError::TooLarge);
                    }
                    let line = self.trailers.len() - self.last_line();
                    if end.is_some() && line <= 2 && self.trailers.ends_with(b"\n") {
                        let blank = &self.trailers[self.last_line()..];
                        if matches!(blank, b"\n" | b"\r\n") {
                            self.trailers.truncate(self.last_line());
                            self.state = State::Done;
                        }
                    }
                }
            }
        }
        Ok(at)
    }

    /// Where the last line that was read starts.
    fn last_line(&self) -> usize {
        let without_end = self.trailers.len().saturating_sub(1);
        self.trailers[..without_end]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |at| at + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn read(
        framing: Framing,
        bytes: &[u8],
        step: usize,
    ) -> Result<(Vec<u8>, usize, Body), HeadError> {
        let mut body = Body::new(framing);
        let mut content = Vec::new();
        let mut used = 0;
        for piece in bytes.chunks(step) {
            let some = body.feed(piece, |part| content.extend_from_slice(part))?;
            used += some;
            if some < piece.len() {
                break;
            }
        }
        Ok((content, used, body))
    }

    #[test]
    fn follows_chunks_in_any_division() {
        let text = b"3;e=1\r\nabc\r\n00A\r\n0123456789\r\n0\r\nX-T: 1\r\nX-U: 2\r\n\r\nGET /next";
        for step in 1..text.len() {
            let (content, used, body) = read(Framing::Chunked, text, step).unwrap();
            assert_eq!(content, b"abc0123456789");
            assert_eq!(used, text.len() - 9);
            assert_eq!(body.trailers(), b"X-T: 1\r\nX-U: 2\r\n");
            assert!(body.is_done());
        }
        let (_, used, body) = read(Framing::Chunked, b"0\r\n\r\nx", 100).unwrap();
        assert_eq!((used, body.trailers()), (5, &b""[..]));
    }

    #[test]
    fn stops_at_the_length() {
        let (content, used, body) = read(Framing::Length(3), b"abcdef", 2).unwrap();
        assert_eq!((&content[..], used, body.is_done()), (&b"abc"[..], 3, true));
        let (_, _, body) = read(Framing::Length(3), b"ab", 2).unwrap();
        assert!(!body.may_end());
        let (content, _, body) = read(Framing::Close, b"abcdef", 2).unwrap();
        assert_eq!(
            (&content[..], body.may_end(), body.is_done()),
            (&b"abcdef"[..], true, false)
        );
        assert!(Body::new(Framing::Empty).is_done());
    }

    #[test]
    fn refuses_damaged_chunks() {
        for text in [
            &b"\r\n"[..],
            b"-1\r\n",
            b"+1\r\na",
            b"0x1\r\na",
            b"g\r\n",
            b"1000000000000000\r\n",
            b"1\r\nab",
        ] {
            assert_eq!(
                read(Framing::Chunked, text, 100).map(|_| ()),
                Err(HeadError::Chunk),
                "{text:?}"
            );
        }
        let long = [b"1;".to_vec(), vec![b'a'; EXTENSION]].concat();
        assert_eq!(
            read(Framing::Chunked, &long, 100).map(|_| ()),
            Err(HeadError::Chunk)
        );
        let many = [b"0\r\n".to_vec(), b"A: b\r\n".repeat(LIMIT / 6 + 2)].concat();
        assert_eq!(
            read(Framing::Chunked, &many, 999).map(|_| ()),
            Err(HeadError::TooLarge)
        );
    }

    proptest! {
        #[test]
        fn reads_what_was_cut_in_chunks(parts in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..40), 0..8), step in 1usize..50) {
            let mut text = Vec::new();
            for part in &parts {
                text.extend_from_slice(format!("{:X}\r\n", part.len()).as_bytes());
                text.extend_from_slice(part);
                text.extend_from_slice(b"\r\n");
            }
            text.extend_from_slice(b"0\r\n\r\n");
            let length = text.len();
            text.extend_from_slice(b"HTTP");
            let (content, used, body) = read(Framing::Chunked, &text, step).unwrap();
            prop_assert_eq!(content, parts.concat());
            prop_assert_eq!(used, length);
            prop_assert!(body.is_done());
        }
    }
}
