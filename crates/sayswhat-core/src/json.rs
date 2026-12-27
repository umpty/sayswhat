//! JSON as it was written: laid out for reading without changing a number, a name or an order.

use std::ops::Range;

/// A deeper body is shown as it came.
const DEPTH: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Open(u8),
    Close(u8),
    Comma,
    Colon,
    Text,
    /// A number, `true`, `false` or `null`.
    Word,
}

/// Cuts JSON into tokens. A place that is not JSON ends it.
#[derive(Debug)]
pub struct Tokens<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Tokens<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Where the reading stopped.
    pub fn at(&self) -> usize {
        self.at
    }
}

impl Iterator for Tokens<'_> {
    type Item = (Token, Range<usize>);

    fn next(&mut self) -> Option<Self::Item> {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.at += 1;
        }
        let start = self.at;
        let rest = &self.bytes[start..];
        let (token, length) = match rest.first()? {
            open @ (b'{' | b'[') => (Token::Open(*open), 1),
            close @ (b'}' | b']') => (Token::Close(*close), 1),
            b',' => (Token::Comma, 1),
            b':' => (Token::Colon, 1),
            b'"' => {
                let mut end = 1;
                loop {
                    match rest.get(end)? {
                        b'\\' => end += 2,
                        b'"' => break,
                        _ => end += 1,
                    }
                }
                (Token::Text, end + 1)
            }
            _ => {
                let word = rest
                    .iter()
                    .take_while(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
                    })
                    .count();
                if word == 0 {
                    return None;
                }
                (Token::Word, word)
            }
        };
        self.at = start + length;
        Some((token, start..self.at))
    }
}

/// Whether this is one whole JSON value.
pub fn is_whole(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_ok()
}

/// Puts every value on its own line. Answers nothing when this is not JSON, or too deep.
pub fn pretty(bytes: &[u8]) -> Option<Vec<u8>> {
    if !is_whole(bytes) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 2);
    let mut depth: usize = 0;
    let mut tokens = Tokens::new(bytes).peekable();
    let line = |out: &mut Vec<u8>, depth: usize| {
        out.push(b'\n');
        out.resize(out.len() + depth * 2, b' ');
    };
    while let Some((token, range)) = tokens.next() {
        match token {
            Token::Open(open) => {
                out.push(open);
                if let Some((Token::Close(close), _)) = tokens.peek() {
                    out.push(*close);
                    tokens.next();
                    continue;
                }
                depth += 1;
                if depth > DEPTH {
                    return None;
                }
                line(&mut out, depth);
            }
            Token::Close(close) => {
                depth = depth.checked_sub(1)?;
                line(&mut out, depth);
                out.push(close);
            }
            Token::Comma => {
                out.push(b',');
                line(&mut out, depth);
            }
            Token::Colon => out.extend_from_slice(b": "),
            Token::Text | Token::Word => out.extend_from_slice(&bytes[range]),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn lays_out_without_changing_anything() {
        let text =
            br#"{"a":1.50e+400,"a":[],"b":{ },"c":[1,{"d":"x\"\\,"}],"n":12345678901234567890}"#;
        let pretty = String::from_utf8(pretty(text).unwrap()).unwrap();
        let expected = "{\n  \"a\": 1.50e+400,\n  \"a\": [],\n  \"b\": {},\n  \"c\": [\n    1,\n    {\n      \"d\": \"x\\\"\\\\,\"\n    }\n  ],\n  \"n\": 12345678901234567890\n}";
        assert_eq!(pretty, expected);
    }

    #[test]
    fn leaves_what_is_not_json() {
        for text in ["", "{", "{\"a\"}", "[1,]", "{\"a\":1} x", "nope"] {
            assert!(pretty(text.as_bytes()).is_none(), "{text}");
        }
        assert!(pretty("[".repeat(100_000).as_bytes()).is_none());
        let nested = |depth| "[".repeat(depth) + &"]".repeat(depth);
        assert!(pretty(nested(500).as_bytes()).is_some());
        assert!(pretty(nested(600).as_bytes()).is_none());
        let mut tokens = Tokens::new(b"\"never ends \\");
        assert_eq!((tokens.next(), tokens.at()), (None, 0));
    }

    fn value() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            Just(serde_json::Value::Null),
            any::<bool>().prop_map(Into::into),
            any::<i64>().prop_map(Into::into),
            ".*".prop_map(Into::into),
        ];
        leaf.prop_recursive(4, 40, 5, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..5).prop_map(Into::into),
                prop::collection::vec((".*", inner), 0..5)
                    .prop_map(|pairs| serde_json::Value::Object(pairs.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn means_the_same(value in value()) {
            let text = serde_json::to_vec(&value).unwrap();
            let again: serde_json::Value = serde_json::from_slice(&pretty(&text).unwrap()).unwrap();
            prop_assert_eq!(again, value);
        }

        #[test]
        fn survives_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
            _ = pretty(&bytes);
            assert!(Tokens::new(&bytes).count() <= bytes.len());
        }
    }
}
