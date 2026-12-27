//! Follows the messages of a WebSocket while its bytes go by unchanged.

use flate2::{Decompress, FlushDecompress, Status};

use crate::head::Fields;
use crate::traffic::FrameKind;

/// What was found in the bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Start(FrameKind),
    /// `control` tells the content of a ping from that of the message it interrupts.
    Content {
        control: bool,
        bytes: &'a [u8],
    },
    End,
}

/// Whether messages are compressed, and whether each starts fresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compression {
    pub client_fresh: bool,
    pub server_fresh: bool,
}

impl Compression {
    /// Reads what the server agreed to.
    pub fn of(answer: &Fields) -> Option<Self> {
        let value = answer.text("sec-websocket-extensions").to_ascii_lowercase();
        let mut parts = value.split([',', ';']).map(str::trim);
        parts.find(|part| *part == "permessage-deflate")?;
        let rest: Vec<&str> = parts.collect();
        Some(Self {
            client_fresh: rest.contains(&"client_no_context_takeover"),
            server_fresh: rest.contains(&"server_no_context_takeover"),
        })
    }
}

struct Inflate {
    state: Decompress,
    fresh: bool,
}

#[derive(Debug, Clone, Copy)]
struct Current {
    left: u64,
    mask: [u8; 4],
    at: usize,
    last: bool,
    control: bool,
}

/// Reads one direction of a WebSocket.
pub struct Frames {
    header: Vec<u8>,
    current: Option<Current>,
    message: Option<bool>,
    inflate: Option<Inflate>,
    broken: bool,
}

impl std::fmt::Debug for Frames {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Frames")
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

impl Frames {
    /// `fresh` is given when messages are compressed, and says whether each stands on its own.
    pub fn new(fresh: Option<bool>) -> Self {
        Self {
            header: Vec::with_capacity(14),
            current: None,
            message: None,
            inflate: fresh.map(|fresh| Inflate {
                state: Decompress::new(false),
                fresh,
            }),
            broken: false,
        }
    }

    /// Whether the bytes stopped being a WebSocket. Nothing more is read then.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    pub fn feed(&mut self, mut bytes: &[u8], mut found: impl FnMut(Event<'_>)) {
        while !bytes.is_empty() && !self.broken {
            if let Some(mut current) = self.current.take() {
                let some =
                    usize::try_from(current.left).map_or(bytes.len(), |left| left.min(bytes.len()));
                let mut plain = bytes[..some].to_vec();
                for byte in &mut plain {
                    *byte ^= current.mask[current.at % 4];
                    current.at += 1;
                }
                bytes = &bytes[some..];
                current.left -= some as u64;
                self.content(&current, &plain, &mut found);
                if current.left == 0 {
                    self.end(&current, &mut found);
                } else {
                    self.current = Some(current);
                }
                continue;
            }
            self.header.push(bytes[0]);
            bytes = &bytes[1..];
            self.start(&mut found);
        }
    }

    fn start(&mut self, found: &mut impl FnMut(Event<'_>)) {
        let [first, second, rest @ ..] = &self.header[..] else {
            return;
        };
        let size = usize::from(second & 0x7f);
        let extra = match size {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let masked = second & 0x80 != 0;
        let mask_at = extra;
        if rest.len() < mask_at + if masked { 4 } else { 0 } {
            return;
        }
        let left = if extra == 0 {
            size as u64
        } else {
            rest[..extra]
                .iter()
                .fold(0, |sum: u64, byte| (sum << 8) | u64::from(*byte))
        };
        let mut mask = [0; 4];
        if masked {
            mask.copy_from_slice(&rest[mask_at..mask_at + 4]);
        }
        let (last, packed, code) = (first & 0x80 != 0, first & 0x40 != 0, first & 0x0f);
        let control = code >= 8;
        let kind = match code {
            0 if self.message.is_some() => None,
            1 if self.message.is_none() => Some(FrameKind::Text),
            2 if self.message.is_none() => Some(FrameKind::Binary),
            8 => Some(FrameKind::Close),
            9 => Some(FrameKind::Ping),
            10 => Some(FrameKind::Pong),
            _ => {
                self.broken = true;
                return;
            }
        };
        if first & 0x30 != 0
            || control && (left > 125 || !last || packed)
            || packed && self.inflate.is_none()
        {
            self.broken = true;
            return;
        }
        self.header.clear();
        if let Some(kind) = kind {
            found(Event::Start(kind));
            if !control {
                self.message = Some(packed);
            }
        }
        let current = Current {
            left,
            mask,
            at: 0,
            last,
            control,
        };
        if left == 0 {
            self.end(&current, found);
        } else {
            self.current = Some(current);
        }
    }

    fn content(&mut self, current: &Current, plain: &[u8], found: &mut impl FnMut(Event<'_>)) {
        if current.control || self.message != Some(true) {
            found(Event::Content {
                control: current.control,
                bytes: plain,
            });
        } else {
            self.unpack(plain, found);
        }
    }

    fn end(&mut self, current: &Current, found: &mut impl FnMut(Event<'_>)) {
        if current.control {
            found(Event::End);
        } else if current.last {
            if self.message.take() == Some(true) {
                self.unpack(&[0, 0, 0xff, 0xff], found);
                if let Some(inflate) = &mut self.inflate
                    && inflate.fresh
                {
                    inflate.state.reset(false);
                }
            }
            found(Event::End);
        }
    }

    fn unpack(&mut self, mut packed: &[u8], found: &mut impl FnMut(Event<'_>)) {
        let Some(inflate) = &mut self.inflate else {
            return;
        };
        let mut out = [0; 16 * 1024];
        loop {
            let (before_in, before_out) = (inflate.state.total_in(), inflate.state.total_out());
            let Ok(status) = inflate
                .state
                .decompress(packed, &mut out, FlushDecompress::Sync)
            else {
                self.broken = true;
                return;
            };
            let used =
                usize::try_from(inflate.state.total_in() - before_in).unwrap_or(packed.len());
            let made = usize::try_from(inflate.state.total_out() - before_out).unwrap_or(0);
            packed = &packed[used..];
            if made > 0 {
                found(Event::Content {
                    control: false,
                    bytes: &out[..made],
                });
            }
            if status == Status::StreamEnd {
                inflate.state.reset(false);
            } else if packed.is_empty() && made < out.len() || used == 0 && made == 0 {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head::Field;
    use flate2::{Compress, Compression as Level, FlushCompress};
    use proptest::prelude::*;

    fn frame(first: u8, mask: Option<[u8; 4]>, content: &[u8]) -> Vec<u8> {
        let bit = if mask.is_some() { 0x80 } else { 0 };
        let mut out = vec![first];
        match content.len() {
            short @ 0..=125 => out.push(bit | u8::try_from(short).unwrap()),
            middle @ 126..=65535 => {
                out.push(bit | 0x7e);
                out.extend_from_slice(&u16::try_from(middle).unwrap().to_be_bytes());
            }
            long => {
                out.push(bit | 0x7f);
                out.extend_from_slice(&(long as u64).to_be_bytes());
            }
        }
        let mask = mask
            .inspect(|mask| out.extend_from_slice(mask))
            .unwrap_or_default();
        out.extend(
            content
                .iter()
                .enumerate()
                .map(|(at, byte)| byte ^ mask[at % 4]),
        );
        out
    }

    fn read(frames: &mut Frames, bytes: &[u8], step: usize) -> Vec<(FrameKind, Vec<u8>)> {
        let mut open: Vec<(FrameKind, Vec<u8>)> = Vec::new();
        let mut done = Vec::new();
        for piece in bytes.chunks(step) {
            frames.feed(piece, |event| match event {
                Event::Start(kind) => open.push((kind, Vec::new())),
                Event::Content { bytes, .. } => open.last_mut().unwrap().1.extend_from_slice(bytes),
                Event::End => done.push(open.pop().unwrap()),
            });
        }
        done
    }

    #[test]
    fn a_ping_between_two_parts_stays_apart() {
        let bytes = [
            frame(0x01, Some([1, 2, 3, 4]), b"hello "),
            frame(0x89, Some([9, 9, 9, 9]), b"ping"),
            frame(0x80, Some([5, 6, 7, 8]), b"world"),
            frame(0x82, None, &vec![7; 70_000]),
            frame(0x88, None, b""),
        ]
        .concat();
        for step in [1, 3, 1000, bytes.len()] {
            let done = read(&mut Frames::new(None), &bytes, step);
            assert_eq!(done[0], (FrameKind::Ping, b"ping".to_vec()));
            assert_eq!(done[1], (FrameKind::Text, b"hello world".to_vec()));
            assert_eq!(done[2], (FrameKind::Binary, vec![7; 70_000]));
            assert_eq!(done[3], (FrameKind::Close, Vec::new()));
        }
    }

    fn pack(state: &mut Compress, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 100);
        state
            .compress_vec(content, &mut out, FlushCompress::Sync)
            .unwrap();
        out.truncate(out.len() - 4);
        out
    }

    #[test]
    fn unpacks_messages_that_lean_on_earlier_ones() {
        let content = b"the same words, the same words again".repeat(1000);
        for fresh in [false, true] {
            let mut state = Compress::new(Level::default(), false);
            let mut bytes = Vec::new();
            for _ in 0..3 {
                bytes.extend(frame(0xc1, None, &pack(&mut state, &content)));
                if fresh {
                    state.reset();
                }
            }
            bytes.extend(frame(0x81, None, b"plain"));
            let done = read(&mut Frames::new(Some(fresh)), &bytes, 11);
            assert_eq!(done.len(), 4);
            assert!(done[..3].iter().all(|(_, text)| *text == content));
            assert_eq!(done[3].1, b"plain");
        }
    }

    #[test]
    fn stops_reading_what_is_no_websocket() {
        for bytes in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            &frame(0x80, None, b"no start"),
            &frame(0x09, None, b"cut ping"),
            &frame(0xc1, None, b"packed without an agreement"),
            &[frame(0x01, None, b"a"), frame(0x81, None, b"b")].concat(),
        ] {
            let mut frames = Frames::new(None);
            read(&mut frames, bytes, 100);
            assert!(frames.is_broken(), "{bytes:?}");
        }
        let mut frames = Frames::new(Some(false));
        read(&mut frames, &frame(0xc1, None, &[0xff; 50]), 100);
        assert!(frames.is_broken());
    }

    #[test]
    fn reads_the_agreement() {
        let fields =
            |value: &'static str| Fields(vec![Field::new("Sec-WebSocket-Extensions", value)]);
        assert_eq!(Compression::of(&Fields::default()), None);
        assert_eq!(Compression::of(&fields("x-other")), None);
        assert_eq!(
            Compression::of(&fields("permessage-deflate; Client_no_context_takeover")),
            Some(Compression {
                client_fresh: true,
                server_fresh: false
            })
        );
    }

    proptest! {
        #[test]
        fn survives_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..300), step in 1usize..40, packed: bool) {
            let mut frames = Frames::new(packed.then_some(false));
            for piece in bytes.chunks(step) {
                frames.feed(piece, |_| ());
            }
        }
    }
}
