//! What a body is, and how it is unpacked.

use std::io::Read;

/// Unpacked to show or to search. More is left out, because a small body can unpack to anything.
pub const UNPACKED: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Media {
    Empty,
    Json,
    Form,
    Multipart(String),
    Image(&'static str),
    /// Messages with their length in front, as gRPC sends them.
    Grpc,
    Protobuf,
    /// Text of any other kind. The word is for colors and says which.
    Text(&'static str),
    Binary,
}

impl Media {
    /// Finds out what a body is by its type, and by its first bytes when the type says little.
    pub fn of(kind: &str, body: &[u8]) -> Self {
        if body.is_empty() {
            return Self::Empty;
        }
        let name = kind
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if let Some(image) = image(body) {
            return Self::Image(image);
        }
        match name.as_str() {
            "application/x-www-form-urlencoded" => return Self::Form,
            "multipart/form-data" | "multipart/mixed" | "multipart/related" => {
                if let Some(boundary) = parameter(kind, "boundary") {
                    return Self::Multipart(boundary);
                }
            }
            "application/x-protobuf"
            | "application/protobuf"
            | "application/vnd.google.protobuf"
            | "application/x-google-protobuf" => {
                return Self::Protobuf;
            }
            _ if name.starts_with("application/grpc") && !name.ends_with("+json") => {
                return Self::Grpc;
            }
            _ => {}
        }
        let whole = std::str::from_utf8(body);
        // A body that is kept in part can end in the middle of a character.
        let is_text = match whole {
            Ok(text) => !text.contains('\0'),
            Err(error) => error.error_len().is_none() && error.valid_up_to() > 0,
        };
        let known = name.starts_with("text/")
            || name.ends_with("+json")
            || name.ends_with("+xml")
            || name.ends_with("/json");
        if !is_text && !known {
            return Self::Binary;
        }
        let first = body.iter().find(|byte| !byte.is_ascii_whitespace());
        if name.ends_with("json")
            || matches!(first, Some(b'{' | b'[')) && crate::json::is_whole(body)
        {
            return Self::Json;
        }
        Self::Text(match name.as_str() {
            "text/html" | "application/xhtml+xml" => "html",
            "text/css" => "css",
            "image/svg+xml" => "xml",
            _ if name.ends_with("xml") => "xml",
            _ if name.contains("javascript") || name.contains("ecmascript") => "script",
            "text/event-stream" => "events",
            "text/csv" | "text/tab-separated-values" => "csv",
            _ => "text",
        })
    }

    pub fn is_text(&self) -> bool {
        matches!(self, Self::Json | Self::Form | Self::Text(_))
    }
}

fn image(body: &[u8]) -> Option<&'static str> {
    match body {
        [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        [
            _,
            _,
            _,
            _,
            b'f',
            b't',
            b'y',
            b'p',
            b'a',
            b'v',
            b'i',
            b'f' | b's',
            ..,
        ] => Some("image/avif"),
        [0, 0, 1, 0, count, 0, ..] if *count > 0 => Some("image/x-icon"),
        _ => None,
    }
}

/// Reads a parameter such as `boundary` from a type.
pub fn parameter(kind: &str, name: &str) -> Option<String> {
    kind.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        let value = value.trim().trim_matches('"');
        (key.trim().eq_ignore_ascii_case(name) && !value.is_empty()).then(|| value.to_owned())
    })
}

/// A body without its coding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpacked {
    pub bytes: Vec<u8>,
    /// Why this is not all of it, or not unpacked at all.
    pub problem: Option<String>,
}

/// Takes off the codings that `Content-Encoding` names, the last one first.
pub fn unpack(codings: &str, body: Vec<u8>, limit: usize) -> Unpacked {
    let mut unpacked = Unpacked {
        bytes: body,
        problem: None,
    };
    if unpacked.bytes.is_empty() {
        return unpacked;
    }
    for coding in codings
        .rsplit(',')
        .map(|coding| coding.trim().to_ascii_lowercase())
        .take(4)
    {
        let bytes = std::mem::take(&mut unpacked.bytes);
        let mut out = Vec::new();
        let limited = limit as u64 + 1;
        let result = match coding.as_str() {
            "" | "identity" => {
                unpacked.bytes = bytes;
                continue;
            }
            "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(&bytes[..])
                .take(limited)
                .read_to_end(&mut out),
            "deflate" => {
                let first = flate2::read::ZlibDecoder::new(&bytes[..])
                    .take(limited)
                    .read_to_end(&mut out);
                if first.is_err() && out.is_empty() {
                    flate2::read::DeflateDecoder::new(&bytes[..])
                        .take(limited)
                        .read_to_end(&mut out)
                } else {
                    first
                }
            }
            "br" => brotli::Decompressor::new(&bytes[..], 4096)
                .take(limited)
                .read_to_end(&mut out),
            "zstd" => match ruzstd::decoding::StreamingDecoder::new(&bytes[..]) {
                Ok(decoder) => decoder.take(limited).read_to_end(&mut out),
                Err(error) => Err(std::io::Error::other(error.to_string())),
            },
            other => {
                unpacked.bytes = bytes;
                unpacked.problem = Some(format!("packed with {}", crate::text::visible(other)));
                return unpacked;
            }
        };
        if let Err(error) = result {
            unpacked.problem = Some(format!("damaged or incomplete {coding}: {error}"));
            if out.is_empty() {
                unpacked.bytes = bytes;
                return unpacked;
            }
        }
        if out.len() > limit {
            out.truncate(limit);
            unpacked.problem = Some(format!("only the first {} MB", limit / 1024 / 1024));
        }
        unpacked.bytes = out;
    }
    unpacked
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn knows_bodies_by_type_and_by_content() {
        let of = |kind: &str, body: &[u8]| Media::of(kind, body);
        assert_eq!(of("application/json", b""), Media::Empty);
        assert_eq!(
            of("application/problem+json; charset=utf-8", b"{"),
            Media::Json
        );
        assert_eq!(of("", b" {\"a\": 1}"), Media::Json);
        assert_eq!(of("text/plain", b"{not json"), Media::Text("text"));
        assert_eq!(
            of("multipart/form-data; boundary=\"x y\"", b"--x"),
            Media::Multipart("x y".into())
        );
        assert_eq!(of("application/grpc+proto", b"\0"), Media::Grpc);
        assert_eq!(
            of("text/html", b"\x89PNG\r\n\x1a\n."),
            Media::Image("image/png")
        );
        assert_eq!(of("image/png", b"<script>"), Media::Text("text"));
        assert_eq!(of("application/octet-stream", b"\0\x01"), Media::Binary);
        assert_eq!(of("text/html", b"na\xefve text"), Media::Text("html"));
        assert_eq!(of("", b"abc\xe2\x82"), Media::Text("text"));
    }

    fn packed(coding: &str, text: &[u8]) -> Vec<u8> {
        match coding {
            "gzip" => {
                let mut writer =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
                writer.write_all(text).unwrap();
                writer.finish().unwrap()
            }
            "deflate" => {
                let mut writer =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
                writer.write_all(text).unwrap();
                writer.finish().unwrap()
            }
            "br" => {
                let mut out = Vec::new();
                let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
                writer.write_all(text).unwrap();
                drop(writer);
                out
            }
            _ => {
                ruzstd::encoding::compress_to_vec(text, ruzstd::encoding::CompressionLevel::Fastest)
            }
        }
    }

    #[test]
    fn unpacks_every_coding() {
        let text = b"the words that come back".repeat(50);
        for coding in ["gzip", "deflate", "br", "zstd"] {
            let body = packed(coding, &text);
            let whole = Unpacked {
                bytes: text.clone(),
                problem: None,
            };
            assert_eq!(unpack(coding, body.clone(), UNPACKED), whole, "{coding}");
            let bomb = unpack(coding, packed(coding, &vec![0; 1 << 20]), 1000);
            assert!(
                bomb.bytes.len() == 1000 && bomb.problem.is_some(),
                "{coding}"
            );
            assert!(
                unpack(coding, body[..body.len() / 2].to_vec(), UNPACKED)
                    .problem
                    .is_some(),
                "{coding}"
            );
            assert!(
                unpack(coding, b"nonsense".to_vec(), UNPACKED)
                    .problem
                    .is_some()
            );
        }
        const { assert!(UNPACKED <= 64 << 20) };
        let twice = packed("br", &packed("gzip", &text));
        assert_eq!(unpack("gzip, br", twice, UNPACKED).bytes, text);
        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        raw.write_all(&text).unwrap();
        assert_eq!(
            unpack("deflate", raw.finish().unwrap(), UNPACKED).bytes,
            text
        );
        assert_eq!(
            unpack("x\u{1b}y", b"a".to_vec(), UNPACKED).problem.unwrap(),
            "packed with x\\u{1b}y"
        );
    }

    #[test]
    fn a_bomb_does_not_go_off() {
        let zeros = vec![0; 20 * 1024 * 1024];
        for coding in ["gzip", "deflate", "br", "zstd"] {
            let bomb = packed(coding, &zeros);
            assert!(bomb.len() < 100_000);
            let unpacked = unpack(coding, bomb, 1024 * 1024);
            assert_eq!(unpacked.bytes.len(), 1024 * 1024);
            assert_eq!(unpacked.problem.unwrap(), "only the first 1 MB");
        }
    }
}
