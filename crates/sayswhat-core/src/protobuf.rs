//! Protocol buffers without their schema: numbers instead of names, and a guess at each value.

use std::fmt::Write;

use crate::media::unpack;
use crate::text::{is_visible, visible};

const DEPTH: usize = 24;
/// The text stops here. What a message holds can be written in less bytes than it takes to show.
const LONGEST: usize = 8 * 1024 * 1024;

/// Reads a varint, and answers it with its length.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0;
    for (at, byte) in bytes.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f).checked_shl(7 * u32::try_from(at).ok()?)?;
        if byte & 0x80 == 0 {
            return Some((value, at + 1));
        }
    }
    None
}

enum Value<'a> {
    Number(u64),
    Eight(u64),
    Bytes(&'a [u8]),
    Four(u32),
    Group(Vec<(u64, Value<'a>)>),
}

/// Reads fields until the end, or until the end of the group with this number.
fn fields<'a>(
    bytes: &mut &'a [u8],
    group: Option<u64>,
    depth: usize,
) -> Option<Vec<(u64, Value<'a>)>> {
    if depth > DEPTH {
        return None;
    }
    let mut found = Vec::new();
    while !bytes.is_empty() {
        let (key, length) = varint(bytes)?;
        *bytes = &bytes[length..];
        let number = key >> 3;
        if number == 0 || number > 0x1fff_ffff {
            return None;
        }
        let value = match key & 7 {
            0 => {
                let (value, length) = varint(bytes)?;
                *bytes = &bytes[length..];
                Value::Number(value)
            }
            1 => Value::Eight(u64::from_le_bytes(take(bytes, 8)?.try_into().ok()?)),
            2 => {
                let (size, length) = varint(bytes)?;
                *bytes = &bytes[length..];
                Value::Bytes(take(bytes, usize::try_from(size).ok()?)?)
            }
            3 => Value::Group(fields(bytes, Some(number), depth + 1)?),
            4 if group == Some(number) => return Some(found),
            5 => Value::Four(u32::from_le_bytes(take(bytes, 4)?.try_into().ok()?)),
            _ => return None,
        };
        found.push((number, value));
    }
    group.is_none().then_some(found)
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (taken, rest) = bytes.split_at_checked(length)?;
    *bytes = rest;
    Some(taken)
}

/// Shows a message, or nothing when it is none.
pub fn show(bytes: &[u8]) -> Option<String> {
    let mut rest = bytes;
    let fields = fields(&mut rest, None, 0)?;
    let mut out = String::new();
    write(&fields, 0, &mut out);
    Some(out)
}

fn write(fields: &[(u64, Value<'_>)], depth: usize, out: &mut String) {
    for (number, value) in fields {
        if out.len() > LONGEST {
            return;
        }
        _ = write!(out, "{:indent$}{number}", "", indent = depth * 2);
        match value {
            Value::Number(value) => {
                _ = write!(out, ": {value}");
                if *value > u64::MAX / 2 {
                    _ = write!(out, " or {}", value.cast_signed());
                }
                out.push('\n');
            }
            Value::Eight(value) => _ = writeln!(out, ": {value} or {:?}", f64::from_bits(*value)),
            Value::Four(value) => _ = writeln!(out, ": {value} or {:?}", f32::from_bits(*value)),
            Value::Group(inside) => nested(inside, depth, out),
            Value::Bytes(bytes) => length(bytes, depth, out),
        }
    }
}

fn nested(fields: &[(u64, Value<'_>)], depth: usize, out: &mut String) {
    out.push_str(" {\n");
    write(fields, depth + 1, out);
    _ = writeln!(out, "{:indent$}}}", "", indent = depth * 2);
}

/// Bytes with a length can be a text, a message, or neither. A text shows itself.
fn length(bytes: &[u8], depth: usize, out: &mut String) {
    let text = std::str::from_utf8(bytes).ok();
    let readable =
        |character: char| is_visible(character) || matches!(character, '\n' | '\r' | '\t');
    if let Some(text) = text.filter(|text| text.chars().all(readable)) {
        _ = writeln!(out, ": \"{}\"", visible(text));
        return;
    }
    let mut rest = bytes;
    if let Some(inside) = fields(&mut rest, None, depth + 1) {
        nested(&inside, depth, out);
        return;
    }
    out.push_str(": ");
    for byte in bytes.iter().take(1024) {
        _ = write!(out, "{byte:02x}");
    }
    let rest = if bytes.len() > 1024 { " and more" } else { "" };
    _ = writeln!(out, "{rest} ({} bytes)", bytes.len());
}

/// Shows a stream of gRPC: messages that each have their length in front.
pub fn show_stream(mut bytes: &[u8], coding: &str) -> String {
    let mut out = String::new();
    let mut number = 1;
    while !bytes.is_empty() && out.len() < LONGEST {
        let head = take(&mut bytes, 5);
        let length =
            head.map(|head| u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize);
        let message = length.and_then(|length| take(&mut bytes, length));
        let (Some(head), Some(message)) = (head, message) else {
            out.push_str("the rest is not a whole message\n");
            break;
        };
        _ = writeln!(out, "message {number}, {} bytes", message.len());
        number += 1;
        let unpacked = if head[0] & 1 == 1 {
            unpack(coding, message.to_vec(), LONGEST)
        } else {
            unpack("", message.to_vec(), LONGEST)
        };
        if let Some(problem) = unpacked.problem {
            _ = writeln!(out, "  {problem}");
        } else if let Some(text) = show(&unpacked.bytes) {
            for line in text.lines() {
                _ = writeln!(out, "  {line}");
            }
        } else {
            _ = writeln!(out, "  not a message");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn shows_every_kind_of_value() {
        let bytes = [
            &b"\x08\x96\x01"[..],                            // 1: 150
            b"\x12\x07testing",                              // 2: "testing"
            b"\x1a\x03\x08\x96\x01",                         // 3 { 1: 150 }
            b"\x25\x00\x00\x80\x3f",                         // 4: 1.0
            b"\x29\x00\x00\x00\x00\x00\x00\xf0\x3f",         // 5: 1.0
            b"\x30\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01", // 6: -1
            b"\x3a\x02\xff\xfe",                             // 7: bytes
            b"\x43\x08\x01\x44",                             // 8: group
            b"\x4a\x02\x1b[",                                // 9: an escape code
        ]
        .concat();
        let expected = "1: 150\n2: \"testing\"\n3 {\n  1: 150\n}\n4: 1065353216 or 1.0\n5: 4607182418800017408 or 1.0\n6: 18446744073709551615 or -1\n7: fffe (2 bytes)\n8 {\n  1: 1\n}\n9: 1b5b (2 bytes)\n";
        assert_eq!(show(&bytes).unwrap(), expected);
    }

    #[test]
    fn refuses_what_is_no_message() {
        for bytes in [
            &b"\x00"[..],
            b"\x08",
            b"\x12\x05ab",
            b"\x0c",
            b"\x0b\x08\x01",
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ] {
            assert_eq!(show(bytes), None, "{bytes:?}");
        }
        assert_eq!(show(&[0x0b; 1000]), None);
        assert_eq!(show(b""), Some(String::new()));
    }

    #[test]
    fn stops_in_a_message_that_is_too_deep() {
        let mut bytes = vec![0x08, 0x01];
        for _ in 0..100 {
            let mut outer = vec![0x0a, u8::try_from(bytes.len() % 128).unwrap() | 0x80];
            outer.push(u8::try_from(bytes.len() / 128).unwrap());
            outer.append(&mut bytes);
            bytes = outer;
        }
        let shown = show(&bytes).unwrap();
        assert_eq!(shown.matches('{').count(), DEPTH, "{shown}");
        const { assert!(DEPTH < 50) };
    }

    #[test]
    fn shows_a_stream() {
        let stream =
            b"\x00\x00\x00\x00\x02\x08\x01\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x09\x08";
        assert_eq!(
            show_stream(stream, ""),
            "message 1, 2 bytes\n  1: 1\nmessage 2, 1 bytes\n  not a message\nthe rest is not a whole message\n"
        );
        assert_eq!(
            show_stream(b"\x01\x00\x00\x00\x01\x00", "odd"),
            "message 1, 1 bytes\n  packed with odd\n"
        );
    }

    proptest! {
        #[test]
        fn survives_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
            _ = show(&bytes);
            _ = show_stream(&bytes, "gzip");
        }
    }
}
