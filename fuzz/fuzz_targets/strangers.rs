//! Everything that reads bytes of strangers. The first byte chooses the reader.

#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use sayswhat_core::body::Body;
use sayswhat_core::filter::Filter;
use sayswhat_core::frames::Frames;
use sayswhat_core::head::{Framing, Head};
use sayswhat_core::media::{Media, unpack};
use sayswhat_core::redact::Redactor;
use sayswhat_core::rules::split_port;
use sayswhat_core::text::is_visible;
use sayswhat_core::view::{Form, View};
use sayswhat_core::{json, protobuf};

const KINDS: [&str; 7] = [
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=a",
    "application/protobuf",
    "application/grpc",
    "text/html",
    "",
];

fuzz_target!(|bytes: &[u8]| {
    let Some((choice, rest)) = bytes.split_first() else {
        return;
    };
    match choice % 8 {
        0 => {
            let mut buffer = BytesMut::from(rest);
            if let Ok(Some(head)) = Head::take(&mut buffer) {
                assert!(rest.ends_with(&[&head.to_bytes()[..], &buffer].concat()));
                _ = Framing::of_request(&head.fields);
                _ = Framing::of_answer("GET", 200, &head.fields);
            }
        }
        1 => {
            let mut body = Body::new(Framing::Chunked);
            let mut content = 0;
            if let Ok(used) = body.feed(rest, |part| content += part.len()) {
                assert!(used <= rest.len() && content <= used);
            }
        }
        2 => {
            let mut frames = Frames::new(Some(choice & 8 != 0));
            for part in rest.chunks(7) {
                frames.feed(part, |_| ());
            }
        }
        3 => {
            for coding in ["gzip", "deflate", "br", "zstd"] {
                assert!(unpack(coding, rest.to_vec(), 1 << 20).bytes.len() <= (1 << 20).max(rest.len()));
            }
        }
        4 => {
            let kind = KINDS[usize::from(choice >> 3) % KINDS.len()];
            for form in [Form::Readable, Form::Plain, Form::Bytes] {
                let part = View::new(rest.to_vec(), kind, "", "gzip", form).part(0, 1000);
                assert!(part.lines.iter().flat_map(|line| line.chars()).all(|letter| letter == '\t' || is_visible(letter)));
            }
        }
        5 => {
            let kind = KINDS[usize::from(choice >> 3) % KINDS.len()];
            let mut redactor = Redactor::new();
            let media = Media::of(kind, rest);
            if let Some(text) = redactor.body(&media, rest)
                && media == Media::Json
                && json::is_whole(rest)
            {
                assert!(json::is_whole(text.as_bytes()));
            }
        }
        6 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                _ = Redactor::new().url(text);
                _ = Filter::new(text);
                _ = split_port(text, 1);
            }
        }
        _ => {
            _ = protobuf::show(rest);
            _ = json::pretty(rest);
        }
    }
});
