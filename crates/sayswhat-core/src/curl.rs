//! Writes a request as a command for curl, in the words of a POSIX shell.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;

use crate::head::Fields;
use crate::media::{Media, UNPACKED, unpack};
use crate::redact::Redactor;
use crate::text::is_visible;
use crate::traffic::{Exchange, Version};

/// The largest body in a command. Systems limit how long a command can be.
const BODY: usize = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Curl {
    pub command: String,
    /// How many secrets were replaced.
    pub hidden: usize,
    /// What the command lacks, for the reader.
    pub lacks: Vec<String>,
}

fn quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:=,@%+".contains(&byte));
    if plain {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// Makes the command. The body is that of the request as it was sent.
pub fn curl(row: &Exchange, fields: &Fields, body: &[u8], hide: bool) -> Curl {
    let mut lacks = Vec::new();
    let mut redactor = hide.then(Redactor::new);
    let url = match &mut redactor {
        Some(redactor) => redactor.url(&row.url()),
        None => row.url(),
    };
    let packed = fields.text("content-encoding");
    let mut fields = fields.clone();
    let mut body = body.to_vec();
    let mut before = String::new();
    if let Some(redactor) = &mut redactor {
        fields = redactor.fields(&fields);
        if !body.is_empty() {
            let unpacked = unpack(&packed, body, UNPACKED);
            let media = Media::of(&row.request.media, &unpacked.bytes);
            body = redactor.body(&media, &unpacked.bytes).map_or_else(
                || {
                    lacks.push("the body, which cannot be searched for secrets".into());
                    Vec::new()
                },
                String::into_bytes,
            );
            fields.remove("content-encoding");
        }
    }
    let mut parts = vec!["curl".to_owned(), "--globoff".into(), "--path-as-is".into()];
    parts.push(
        if row.version == Version::Http2 {
            "--http2"
        } else {
            "--http1.1"
        }
        .into(),
    );
    match &*row.method {
        "GET" if body.is_empty() => {}
        "HEAD" => parts.push("--head".into()),
        "POST" if !body.is_empty() => {}
        method => parts.push(format!("--request {}", quote(method))),
    }
    let mut header = |text: String| parts.push(format!("--header {}", quote(&text)));
    for field in &fields.0 {
        let (name, value) = (
            String::from_utf8_lossy(&field.name),
            String::from_utf8_lossy(&field.value),
        );
        let of_curl = ["content-length", "transfer-encoding", "connection", "host"]
            .iter()
            .any(|own| field.is(own));
        if name.starts_with(':') || of_curl && !(field.is("host") && value != authority(row)) {
            continue;
        }
        if !value.chars().all(is_visible) {
            lacks.push(format!("the header {name}, which has invisible characters"));
        } else if value.is_empty() {
            header(format!("{name};"));
        } else {
            header(format!("{name}: {value}"));
        }
    }
    // Without these, curl adds a header that the program did not send.
    for (name, applies) in [
        ("User-Agent", true),
        ("Accept", true),
        ("Content-Type", !body.is_empty()),
    ] {
        if applies && fields.get(&name.to_ascii_lowercase()).is_none() {
            header(format!("{name}:"));
        }
    }
    if fields.get("accept-encoding").is_some() {
        parts.push("--compressed".into());
    }
    if row.request.body.is_cut() || body.len() > BODY {
        lacks.push("the body, which is too large for a command".into());
    } else if !body.is_empty() {
        let readable = std::str::from_utf8(&body).ok().filter(|text| {
            text.chars()
                .all(|character| is_visible(character) || matches!(character, '\n' | '\t'))
        });
        if let Some(text) = readable {
            parts.push(format!("--data-raw {}", quote(text)));
        } else {
            before = format!(
                "printf %s {} | base64 -d | ",
                quote(&STANDARD.encode(&body))
            );
            parts.push("--data-binary @-".into());
        }
    }
    parts.push(quote(&url));
    Curl {
        command: format!("{before}{}", parts.join(" \\\n  ")),
        hidden: redactor.map_or(0, |redactor| redactor.hidden),
        lacks,
    }
}

fn authority(row: &Exchange) -> String {
    let origin = row.origin();
    origin
        .split_once("://")
        .map_or_default(|(_, host)| host.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::head::Field;
    use crate::traffic::tests::{start, traffic};
    use crate::traffic::{Limits, Start};

    fn row(method: &str, path: &str) -> Exchange {
        let traffic = traffic(Limits::default());
        let id = traffic.begin(Start {
            method: method.into(),
            ..start(path)
        });
        traffic.get(id).unwrap()
    }

    fn fields(pairs: &[(&'static str, &'static str)]) -> Fields {
        Fields(
            pairs
                .iter()
                .map(|(name, value)| Field::new(*name, *value))
                .collect(),
        )
    }

    #[test]
    fn quotes_what_a_shell_would_read() {
        let fields = fields(&[
            ("host", "example.test"),
            ("X-Odd", "it's $HOME `id`"),
            ("X-Empty", ""),
            ("content-length", "3"),
        ]);
        let made = curl(
            &row("POST", "/a?x=1&y=[2]"),
            &fields,
            b"@/etc/passwd",
            false,
        );
        let expected = "curl \\\n  --globoff \\\n  --path-as-is \\\n  --http1.1 \\\n  --header 'X-Odd: it'\\''s $HOME `id`' \\\n  --header 'X-Empty;' \\\n  --header User-Agent: \\\n  --header Accept: \\\n  --header Content-Type: \\\n  --data-raw @/etc/passwd \\\n  'https://example.test/a?x=1&y=[2]'";
        assert_eq!(made.command, expected);
        assert_eq!(made.lacks, [] as [String; 0]);
    }

    #[test]
    fn hides_secrets_and_counts_them() {
        let fields = fields(&[
            ("Authorization", "Bearer abcdefgh"),
            ("Content-Type", "application/json"),
        ]);
        let made = curl(
            &row("PUT", "/?token=abc"),
            &fields,
            br#"{"password":"x"}"#,
            true,
        );
        assert_eq!(made.hidden, 3);
        assert!(
            made.command.contains("'Authorization: Bearer [hidden 2]'")
                && made.command.contains("--request PUT")
        );
        let open = curl(
            &row("PUT", "/?token=abc"),
            &fields,
            br#"{"password":"x"}"#,
            false,
        );
        assert!(open.hidden == 0 && open.command.contains("abcdefgh"));
    }

    #[test]
    fn says_what_is_missing() {
        let escape = Fields(vec![Field::new("X-Bad", "a\u{1b}[2Jb")]);
        let made = curl(&row("POST", "/"), &escape, &vec![b'a'; BODY + 1], false);
        assert_eq!(made.lacks.len(), 2);
        assert!(!made.command.contains('\u{1b}'));
        let made = curl(&row("POST", "/"), &Fields::default(), b"a\0b\x1b", false);
        assert!(
            made.command
                .starts_with("printf %s YQBiGw== | base64 -d | curl")
        );
        assert!(made.command.contains("--data-binary @-"));
        assert_eq!(
            curl(&row("POST", "/"), &Fields::default(), b"\0", true)
                .lacks
                .len(),
            1
        );
        assert!(
            curl(&row("HEAD", "/"), &Fields::default(), b"", false)
                .command
                .contains("--head")
        );
    }
}
