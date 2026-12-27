//! One exchange in one line, for people and for programs.

use std::fmt::Write;

use serde::Serialize;

use crate::moment;
use crate::redact::Redactor;
use crate::text::visible;
use crate::traffic::{Exchange, Kind, State};

/// The fields of `--json`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Line {
    pub id: u64,
    pub started: String,
    pub kind: Kind,
    pub method: String,
    pub url: String,
    pub version: &'static str,
    /// Nothing when there was no answer.
    pub status: Option<u16>,
    pub error: Option<String>,
    pub request_bytes: u64,
    pub answer_bytes: u64,
    pub media: String,
    pub milliseconds: f32,
    pub messages: u64,
    /// The rules that changed something.
    pub changed: Vec<String>,
}

impl Line {
    /// Secrets in the address are replaced unless they are to be kept.
    pub fn new(row: &Exchange, keep_secrets: bool) -> Self {
        let url = if keep_secrets {
            row.url()
        } else {
            Redactor::new().url(&row.url())
        };
        Self {
            id: row.id,
            started: moment::write(row.started),
            kind: row.kind,
            method: row.method.to_string(),
            url,
            version: row.version.text(),
            status: Some(row.status).filter(|status| *status > 0),
            error: match &row.state {
                State::Failed(why) => Some(why.clone()),
                _ => None,
            },
            request_bytes: row.request.body.length,
            answer_bytes: row.answer.body.length,
            media: row.answer.media.to_string(),
            milliseconds: row.times.done.unwrap_or_else(|| row.elapsed()),
            messages: row.frames.len() as u64 + row.frames_dropped,
            changed: row.changed.iter().map(ToString::to_string).collect(),
        }
    }

    /// For a terminal, without anything that could give it orders.
    pub fn text(&self) -> String {
        let status = self
            .status
            .map_or_else(|| "---".to_owned(), |status| format!("{status:03}"));
        let mut line = format!("{status} {} {}", visible(&self.method), visible(&self.url));
        if self.kind == Kind::WebSocket {
            _ = write!(line, "  {} messages", self.messages);
        }
        _ = write!(
            line,
            "  {}  {}",
            size(self.answer_bytes),
            time(self.milliseconds)
        );
        if !self.changed.is_empty() {
            _ = write!(line, "  changed: {}", visible(&self.changed.join(", ")));
        }
        if let Some(error) = &self.error {
            _ = write!(line, "  {}", visible(error));
        }
        line
    }
}

#[expect(clippy::cast_precision_loss, reason = "three digits are shown")]
pub fn size(bytes: u64) -> String {
    match bytes {
        0..1000 => format!("{bytes} B"),
        1000..1_000_000 => format!("{:.1} kB", bytes as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", bytes as f64 / 1e6),
        _ => format!("{:.1} GB", bytes as f64 / 1e9),
    }
}

pub fn time(milliseconds: f32) -> String {
    if milliseconds < 1000.0 {
        format!("{milliseconds:.0} ms")
    } else {
        format!("{:.1} s", milliseconds / 1000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::Limits;
    use crate::traffic::tests::{start, traffic};

    #[test]
    fn a_line_gives_no_orders_and_no_secrets() {
        let traffic = traffic(Limits::default());
        let id = traffic.begin(start("/\u{1b}[2J?token=abc"));
        traffic.update(id, |row| {
            row.changed.push("a\nrule".into());
            row.finish(State::Failed("no\u{7}".into()));
            row.times.done = Some(1234.0);
        });
        let row = traffic.get(id).unwrap();
        let line = Line::new(&row, false);
        assert_eq!(
            line.text(),
            "--- GET https://example.test/\\u{1b}[2J?token=[hidden 1]  0 B  1.2 s  changed: a\\nrule  no\\u{7}"
        );
        assert!(Line::new(&row, true).url.ends_with("token=abc"));
    }

    #[test]
    fn writes_sizes() {
        let sizes: Vec<String> = [999, 1000, 1_500_000, 2_000_000_000].map(size).into();
        assert_eq!(sizes, ["999 B", "1.0 kB", "1.5 MB", "2.0 GB"]);
        assert_eq!(time(999.0), "999 ms");
    }
}
