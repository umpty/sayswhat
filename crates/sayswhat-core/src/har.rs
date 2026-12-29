//! Writes the list as an HTTP archive, and reads one.

use std::io::{self, Write};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::head::{Field, Fields, is_value};
use crate::media::{Media, UNPACKED, unpack};
use crate::moment;
use crate::redact::{Redactor, unpercent};
use crate::traffic::{
    Exchange, Frame, FrameKind, Kind, Message, ReadError, Source, Start, State, Stored, Times,
    Traffic, Version, default_port, plain_head,
};

const WITH_SECRETS: &str =
    "Holds passwords, tokens and cookies as they were sent. Do not share it.";
const LARGEST: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secrets {
    Hide,
    Keep,
}

#[derive(Debug, thiserror::Error)]
pub enum HarError {
    #[error("{0}: {1}")]
    File(String, io::Error),
    #[error("{0} is not an HTTP archive: {1}")]
    Damaged(String, serde_json::Error),
    #[error("{0} is larger than 1 GB")]
    TooLarge(String),
    #[error("the name of a file with secrets has to say so. Call it {0}")]
    Name(String),
    #[error("{0}")]
    Read(#[from] ReadError),
}

/// What was written, and what is not in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Written {
    pub requests: usize,
    /// Values that were replaced.
    pub hidden: usize,
    /// Bodies that could not be searched for secrets, and are not in the file.
    pub left_out: usize,
    /// Bodies that were not kept whole, because of their size or because storage was full.
    pub cut: usize,
}

/// The name a file with secrets has to have.
pub fn name_with_secrets(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    if name.to_ascii_lowercase().contains("secrets") {
        return None;
    }
    let (stem, end) = name
        .rsplit_once('.')
        .map_or((name.as_ref(), String::new()), |(stem, end)| {
            (stem, format!(".{end}"))
        });
    Some(format!("{stem}-with-secrets{end}"))
}

/// Writes the file at once, readable by its owner only.
pub fn write_file(
    traffic: &Traffic,
    wanted: &dyn Fn(&Exchange) -> bool,
    path: &Path,
    secrets: Secrets,
) -> Result<Written, HarError> {
    if secrets == Secrets::Keep
        && let Some(better) = name_with_secrets(path)
    {
        return Err(HarError::Name(better));
    }
    let at = |error| HarError::File(path.display().to_string(), error);
    let name = path.display().to_string();
    // A pipe or a device is written to. Replacing it would take it from everybody else.
    if std::fs::metadata(path).is_ok_and(|found| !found.is_file() && !found.is_dir()) {
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .map_err(at)?;
        let mut out = io::BufWriter::new(file);
        let written = write(traffic, wanted, &mut out, secrets, &name)?;
        out.flush().map_err(at)?;
        return Ok(written);
    }
    // Behind a link, the file is replaced and not the link.
    let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    let directory = real
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory).map_err(at)?;
    let written = write(
        traffic,
        wanted,
        &mut io::BufWriter::new(&mut file),
        secrets,
        &name,
    )?;
    file.as_file().sync_all().map_err(at)?;
    file.persist(&real).map_err(|error| at(error.error))?;
    Ok(written)
}

/// Writes one entry after the other, so that a long list does not have to fit in memory.
pub fn write(
    traffic: &Traffic,
    wanted: &dyn Fn(&Exchange) -> bool,
    out: &mut impl Write,
    secrets: Secrets,
    name: &str,
) -> Result<Written, HarError> {
    let at = |error| HarError::File(name.to_owned(), error);
    let mut rows = Vec::new();
    traffic.visit(|row| {
        if row.kind != Kind::Tunnel && wanted(row) {
            rows.push(row.id);
        }
    });
    let mut maker = Maker {
        traffic,
        redactor: (secrets == Secrets::Hide).then(Redactor::new),
        written: Written::default(),
    };
    if maker.redactor.is_some() {
        for id in &rows {
            if let Some(row) = traffic.get(*id) {
                maker.entry(&row)?;
            }
        }
        if let Some(redactor) = &mut maker.redactor {
            redactor.settle();
        }
        maker.written = Written::default();
    }
    let mut log = json!({
        "version": "1.2",
        "creator": { "name": "sayswhat", "version": env!("CARGO_PKG_VERSION") },
        // Optional in the format, but the developer tools of Firefox stop without it.
        "pages": [],
    });
    if secrets == Secrets::Keep {
        log["comment"] = WITH_SECRETS.into();
    } else {
        log["comment"] =
            "Passwords, tokens and cookies are replaced by [hidden] and a number.".into();
    }
    let start = log.to_string();
    out.write_all(format!("{{\"log\":{},\"entries\":[", &start[..start.len() - 1]).as_bytes())
        .map_err(at)?;
    for id in rows {
        let Some(row) = traffic.get(id) else {
            continue;
        };
        let entry = maker.entry(&row)?;
        let comma: &[u8] = if maker.written.requests > 0 {
            b",\n"
        } else {
            b"\n"
        };
        out.write_all(comma).map_err(at)?;
        serde_json::to_writer(&mut *out, &entry).map_err(|error| at(error.into()))?;
        maker.written.requests += 1;
    }
    out.write_all(b"\n]}}\n").map_err(at)?;
    out.flush().map_err(at)?;
    maker.written.hidden = maker.redactor.map_or(0, |redactor| redactor.hidden);
    Ok(maker.written)
}

struct Maker<'a> {
    traffic: &'a Traffic,
    redactor: Option<Redactor>,
    written: Written,
}

impl Maker<'_> {
    fn fields(&mut self, stored: &Stored) -> Result<Fields, HarError> {
        let fields = self.traffic.head(stored)?.fields;
        Ok(match &mut self.redactor {
            Some(redactor) => redactor.fields(&fields),
            None => fields,
        })
    }

    fn entry(&mut self, row: &Exchange) -> Result<Value, HarError> {
        let url = match &mut self.redactor {
            Some(redactor) => redactor.url(&row.url()),
            None => row.url(),
        };
        let query = url
            .split('#')
            .next()
            .and_then(|url| url.split_once('?'))
            .map_or_default(|(_, query)| pairs(query));
        let mut entry = json!({
            "startedDateTime": moment::write(row.started),
            "time": rounded(row.times.done.unwrap_or_default()),
            "request": {
                "method": &*row.method,
                "url": url,
                "httpVersion": row.version.text(),
                "queryString": query,
            },
            "response": {
                "status": row.status,
                "httpVersion": row.version.text(),
            },
            "cache": {},
            "timings": timings(row),
        });
        let asked = self.fields(&row.request.head)?;
        let packed = self
            .traffic
            .head(&row.request.head)?
            .fields
            .text("content-encoding");
        Self::message(&mut entry["request"], &row.request, &asked);
        if row.request.body.length > 0 {
            let mut data = json!({ "mimeType": &*row.request.media });
            match self.body(&row.request, &packed)? {
                Some(Content::Text(text)) => {
                    if matches!(Media::of(&row.request.media, text.as_bytes()), Media::Form) {
                        data["params"] = pairs(&text).into();
                    }
                    data["text"] = text.into();
                }
                Some(Content::Bytes(bytes)) => {
                    data["text"] = STANDARD.encode(bytes).into();
                    data["_encoding"] = "base64".into();
                }
                None => {
                    data["comment"] =
                        "not in this file, because it cannot be searched for secrets".into();
                }
            }
            entry["request"]["postData"] = data;
        }
        let answered = self.fields(&row.answer.head)?;
        let packed = self
            .traffic
            .head(&row.answer.head)?
            .fields
            .text("content-encoding");
        Self::message(&mut entry["response"], &row.answer, &answered);
        entry["response"]["statusText"] = self.reason(row)?.into();
        entry["response"]["redirectURL"] = answered.text("location").into();
        let mut content = json!({ "size": row.answer.body.length, "mimeType": &*row.answer.media });
        if row.answer.body.length > 0 && row.kind == Kind::Http {
            match self.body(&row.answer, &packed)? {
                Some(Content::Text(text)) => content["text"] = text.into(),
                Some(Content::Bytes(bytes)) => {
                    content["text"] = STANDARD.encode(bytes).into();
                    content["encoding"] = "base64".into();
                }
                None => {
                    content["comment"] =
                        "not in this file, because it cannot be searched for secrets".into();
                }
            }
        }
        entry["response"]["content"] = content;
        if let Some(server) = row.server {
            entry["serverIPAddress"] = server.ip().to_string().into();
            entry["connection"] = server.port().to_string().into();
        }
        if let State::Failed(why) = &row.state {
            entry["response"]["_error"] = why.as_str().into();
        }
        if !row.changed.is_empty() {
            entry["_changed"] = row
                .changed
                .iter()
                .map(|name| Value::from(&**name))
                .collect();
        }
        if row.kind == Kind::WebSocket {
            entry["_resourceType"] = "websocket".into();
            entry["_webSocketMessages"] = self.frames(row)?;
        }
        Ok(entry)
    }

    fn message(value: &mut Value, message: &Message, fields: &Fields) {
        let headers = fields.0.iter().map(|field| {
            json!({ "name": String::from_utf8_lossy(&field.name), "value": String::from_utf8_lossy(&field.value) })
        });
        value["headers"] = headers.collect();
        value["cookies"] = cookies(fields);
        value["headersSize"] = message.head.length.into();
        value["bodySize"] = message.body.length.into();
    }

    fn reason(&self, row: &Exchange) -> Result<String, HarError> {
        let first = self.traffic.head(&row.answer.head)?.first;
        let reason = crate::head::status_line(&first)
            .map(|(_, reason, _)| String::from_utf8_lossy(reason).into_owned());
        Ok(reason.unwrap_or_default())
    }

    fn body(&mut self, message: &Message, packed: &str) -> Result<Option<Content>, HarError> {
        let body = match self.traffic.read(&message.body, usize::MAX) {
            Ok(body) => body,
            Err(ReadError::Gone) => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let unpacked = unpack(packed, body, UNPACKED);
        if message.body.is_cut() || unpacked.problem.is_some() || unpacked.bytes.is_empty() {
            self.written.cut += 1;
        }
        let media = Media::of(&message.media, &unpacked.bytes);
        if let Some(redactor) = &mut self.redactor {
            let hidden = redactor.body(&media, &unpacked.bytes);
            if hidden.is_none() {
                self.written.left_out += 1;
            }
            return Ok(hidden.map(Content::Text));
        }
        Ok(Some(match String::from_utf8(unpacked.bytes) {
            Ok(text) => Content::Text(text),
            Err(error) => Content::Bytes(error.into_bytes()),
        }))
    }

    fn frames(&mut self, row: &Exchange) -> Result<Value, HarError> {
        let mut all = Vec::new();
        for frame in &row.frames {
            let body = match self.traffic.read(&frame.body, usize::MAX) {
                Ok(body) => body,
                Err(ReadError::Gone) => Vec::new(),
                Err(error) => return Err(error.into()),
            };
            self.written.cut += usize::from(frame.body.is_cut());
            let opcode = match frame.kind {
                FrameKind::Text => 1,
                FrameKind::Binary => 2,
                FrameKind::Close => 8,
                FrameKind::Ping => 9,
                FrameKind::Pong => 10,
            };
            let text = std::str::from_utf8(&body)
                .ok()
                .filter(|_| frame.kind == FrameKind::Text);
            let data = match (&mut self.redactor, text) {
                (Some(redactor), Some(_)) => redactor.body(&Media::of("", &body), &body),
                (None, Some(text)) => Some(text.to_owned()),
                (Some(_), None) if body.is_empty() => Some(String::new()),
                (Some(_), None) => {
                    self.written.left_out += 1;
                    None
                }
                (None, None) => Some(STANDARD.encode(&body)),
            };
            all.push(json!({
                "type": if frame.from_client { "send" } else { "receive" },
                "time": (row.started + f64::from(frame.at)) / 1000.0,
                "opcode": opcode,
                "data": data,
            }));
        }
        Ok(all.into())
    }
}

enum Content {
    Text(String),
    Bytes(Vec<u8>),
}

fn pairs(text: &str) -> Vec<Value> {
    let pairs = text.split('&').filter(|pair| !pair.is_empty()).map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        json!({ "name": unpercent(&name.replace('+', " ")), "value": unpercent(&value.replace('+', " ")) })
    });
    pairs.collect()
}

fn cookies(fields: &Fields) -> Value {
    let cookie = |pair: &str| {
        let (name, value) = pair.split_once('=').unwrap_or(("", pair));
        json!({ "name": name.trim(), "value": value.trim() })
    };
    let text = |value: &bytes::Bytes| String::from_utf8_lossy(value).into_owned();
    let sent = fields
        .all("cookie")
        .flat_map(|value| text(value).split(';').map(cookie).collect::<Vec<_>>());
    let given = fields
        .all("set-cookie")
        .map(|value| cookie(text(value).split(';').next().unwrap_or_default()));
    sent.chain(given).collect()
}

/// Three digits after the point are more than a clock knows.
fn rounded(time: f32) -> f64 {
    (f64::from(time) * 1000.0).round() / 1000.0
}

fn timings(row: &Exchange) -> Value {
    let times = &row.times;
    let (sent, answered, done) = (times.sent, times.answered, times.done);
    let before = [times.resolve, times.connect, times.secure]
        .iter()
        .flatten()
        .sum::<f32>();
    json!({
        "blocked": -1,
        "dns": rounded(times.resolve.unwrap_or(-1.0)),
        // By the definition of the format, the time for encryption is a part of that to connect.
        "connect": rounded(times.connect.map_or(-1.0, |connect| connect + times.secure.unwrap_or_default())),
        "ssl": rounded(times.secure.unwrap_or(-1.0)),
        "send": rounded(sent.map_or(0.0, |sent| (sent - before).max(0.0))),
        "wait": rounded(answered.map_or(0.0, |answered| (answered - sent.unwrap_or(answered)).max(0.0))),
        "receive": rounded(done.zip(answered).map_or(0.0, |(done, answered)| (done - answered).max(0.0))),
    })
}

#[derive(Debug, Deserialize)]
struct Archive {
    log: Log,
}

#[derive(Debug, Deserialize)]
struct Log {
    entries: Vec<Value>,
}

/// What was read, and what could not be.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Loaded {
    pub requests: usize,
    pub skipped: usize,
}

/// Adds the requests of an archive to the list.
pub fn load(traffic: &Traffic, path: &Path) -> Result<Loaded, HarError> {
    let name = path.display().to_string();
    let at = |error| HarError::File(name.clone(), error);
    let file = std::fs::File::open(path).map_err(at)?;
    if file.metadata().map_err(at)?.len() > LARGEST {
        return Err(HarError::TooLarge(name));
    }
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut io::Read::take(file, LARGEST), &mut bytes).map_err(at)?;
    let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    let archive: Archive =
        serde_json::from_slice(text).map_err(|error| HarError::Damaged(name.clone(), error))?;
    let mut loaded = Loaded::default();
    for entry in &archive.log.entries {
        if add(traffic, entry).is_some() {
            loaded.requests += 1;
        } else {
            loaded.skipped += 1;
        }
    }
    Ok(loaded)
}

fn clean(value: &Value) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .replace(['\r', '\n', '\0'], " ")
}

fn fields(value: &Value) -> Fields {
    let field = |header: &Value| {
        let name = clean(&header["name"]);
        let valid = !name.is_empty()
            && is_value(name.as_bytes())
            && !name.contains(' ')
            && !name.chars().skip(1).any(|letter| letter == ':');
        valid.then(|| Field::new(name, clean(&header["value"])))
    };
    Fields(
        value["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .take(1000)
            .filter_map(field)
            .collect(),
    )
}

fn content(value: &Value, encoding: &str) -> Vec<u8> {
    let text = value["text"].as_str().unwrap_or_default();
    if value[encoding] == "base64" {
        STANDARD.decode(text).unwrap_or_default()
    } else {
        text.as_bytes().to_vec()
    }
}

#[expect(clippy::cast_possible_truncation, reason = "a time of a request fits")]
fn time(value: &Value) -> Option<f32> {
    let time = value.as_f64()?;
    (0.0..1e9).contains(&time).then_some(time as f32)
}

fn is_http2(version: &Value) -> bool {
    let version = version.as_str().unwrap_or_default().to_ascii_lowercase();
    version.contains('2') || version == "h3"
}

/// Reads the address of an entry, or nothing when it is none that this program could have seen.
fn start(entry: &Value) -> Option<Start> {
    let request = &entry["request"];
    let method = clean(&request["method"]);
    let url = clean(&request["url"]);
    let (scheme, rest) = url.split_once("://")?;
    let scheme = match scheme {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, port) = crate::rules::split_port(&rest[..end], default_port(scheme)?)?;
    if !crate::head::is_name(method.as_bytes()) {
        return None;
    }
    let path = &rest[end..];
    let slash = if path.starts_with('/') { "" } else { "/" };
    let new = is_http2(&request["httpVersion"]) || is_http2(&entry["response"]["httpVersion"]);
    let socket = entry["_webSocketMessages"].is_array();
    Some(Start {
        client: None,
        source: Source::File,
        kind: if socket { Kind::WebSocket } else { Kind::Http },
        method,
        scheme,
        host,
        port,
        path: format!("{slash}{path}"),
        version: if new { Version::Http2 } else { Version::Http11 },
    })
}

/// Stores the fields of a message. The bodies in an archive are unpacked already, whatever the
/// headers say.
fn store_head(traffic: &Traffic, first: &str, message: &Value) -> Stored {
    let mut fields = fields(message);
    fields.remove("content-encoding");
    let new = fields
        .0
        .first()
        .is_some_and(|field| field.name.starts_with(b":"));
    let first = if new {
        String::new()
    } else {
        format!("{first}\r\n")
    };
    traffic.store(&[first.into_bytes(), plain_head(&fields)].concat())
}

fn add(traffic: &Traffic, entry: &Value) -> Option<u64> {
    let start = start(entry)?;
    let (request, answer) = (&entry["request"], &entry["response"]);
    let first = format!("{} {} HTTP/1.1", start.method, start.path);
    let id = traffic.begin(start);
    let status = answer["status"]
        .as_u64()
        .and_then(|status| u16::try_from(status).ok())
        .filter(|status| *status < 1000)
        .unwrap_or(0);
    let asked = store_head(traffic, &first, request);
    let first = format!("HTTP/1.1 {status:03} {}", clean(&answer["statusText"]));
    let answered = store_head(traffic, &first, answer);
    let sent = content(&request["postData"], "_encoding");
    let got = content(&answer["content"], "encoding");
    traffic.append(id, &sent, |row| Some(&mut row.request.body));
    traffic.append(id, &got, |row| Some(&mut row.answer.body));
    let started = entry["startedDateTime"]
        .as_str()
        .and_then(moment::read)
        .unwrap_or(0.0);
    traffic.update(id, |row| {
        row.started = started;
        row.status = status;
        row.request.head = asked;
        row.request.media = clean(&request["postData"]["mimeType"]).into();
        row.answer.head = answered;
        row.answer.media = clean(&answer["content"]["mimeType"]).into();
        let size = answer["content"]["size"].as_u64().unwrap_or(0);
        row.answer.body.length = row.answer.body.length.max(size);
        row.times = times(entry);
        let changed = entry["_changed"].as_array().into_iter().flatten();
        row.changed = changed.take(50).map(|name| clean(name).into()).collect();
        let error = clean(&answer["_error"]);
        row.state = if error.is_empty() {
            State::Done
        } else {
            State::Failed(error)
        };
    });
    let frames = entry["_webSocketMessages"].as_array().into_iter().flatten();
    for frame in frames.take(10_000) {
        add_frame(traffic, id, frame, started);
    }
    Some(id)
}

fn times(entry: &Value) -> Times {
    let timings = &entry["timings"];
    let done = time(&entry["time"]).unwrap_or(0.0);
    let secure = time(&timings["ssl"]);
    let answered = time(&timings["receive"]).map(|receive| (done - receive).max(0.0));
    Times {
        resolve: time(&timings["dns"]),
        connect: time(&timings["connect"])
            .map(|connect| (connect - secure.unwrap_or(0.0)).max(0.0)),
        secure,
        sent: answered
            .zip(time(&timings["wait"]))
            .map(|(answered, wait)| (answered - wait).max(0.0)),
        answered,
        done: Some(done),
    }
}

fn add_frame(traffic: &Traffic, id: u64, frame: &Value, started: f64) {
    let kind = match frame["opcode"].as_u64() {
        Some(1) => FrameKind::Text,
        Some(8) => FrameKind::Close,
        Some(9) => FrameKind::Ping,
        Some(10) => FrameKind::Pong,
        _ => FrameKind::Binary,
    };
    let data = frame["data"].as_str().unwrap_or_default();
    let bytes = if kind == FrameKind::Text {
        data.as_bytes().to_vec()
    } else {
        STANDARD.decode(data).unwrap_or_default()
    };
    let at = frame["time"]
        .as_f64()
        .map(|time| (time * 1000.0 - started).into());
    let at = at.and_then(|at: Value| time(&at)).unwrap_or(0.0);
    traffic.update(id, |row| {
        row.frames.push_back(Frame {
            from_client: frame["type"] == "send",
            kind,
            at,
            body: Stored::default(),
        });
    });
    traffic.append(id, &bytes, |row| {
        row.frames.back_mut().map(|frame| &mut frame.body)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::Limits;
    use crate::traffic::tests::{start as begin, traffic};

    fn fill(traffic: &Traffic) -> u64 {
        let id = traffic.begin(begin("/x?token=abc123secret&page=2"));
        let asked = traffic.store(b"POST /x?token=abc123secret&page=2 HTTP/1.1\r\nCookie: sid=cookie-secret-4f9a1c0be2d3\r\nA: b\r\n\r\n");
        let answered =
            traffic.store(b"HTTP/1.1 201 Made\r\nContent-Type: application/json\r\n\r\n");
        traffic.append(id, br#"{"password":"body-secret"}"#, |row| {
            Some(&mut row.request.body)
        });
        traffic.append(
            id,
            br#"{"echo":"cookie-secret-4f9a1c0be2d3 body-secret abc123secret"}"#,
            |row| Some(&mut row.answer.body),
        );
        traffic.update(id, |row| {
            row.started = 1_798_761_599_999.0;
            row.request.head = asked;
            row.request.media = "application/json".into();
            row.answer.head = answered;
            row.answer.media = "application/json".into();
            row.status = 201;
            row.finish(State::Done);
        });
        id
    }

    fn text(traffic: &Traffic, secrets: Secrets) -> (String, Written) {
        let mut out = Vec::new();
        let written = write(traffic, &|_| true, &mut out, secrets, "x").unwrap();
        (String::from_utf8(out).unwrap(), written)
    }

    #[test]
    fn has_the_empty_list_of_pages_that_firefox_wants() {
        let traffic = traffic(Limits::default());
        fill(&traffic);
        let (hidden, _) = text(&traffic, Secrets::Hide);
        let file: Value = serde_json::from_str(&hidden).unwrap();
        assert_eq!(file["log"]["pages"], json!([]));
    }

    #[test]
    fn leaves_secrets_out_unless_asked() {
        let traffic = traffic(Limits::default());
        fill(&traffic);
        let (hidden, written) = text(&traffic, Secrets::Hide);
        assert!(
            !hidden.contains("secret\"")
                && !hidden.contains("-secret")
                && !hidden.contains("abc123"),
            "{hidden}"
        );
        assert!(written.hidden >= 6 && hidden.contains("[hidden 1]"));
        let (kept, written) = text(&traffic, Secrets::Keep);
        assert!(kept.contains("cookie-secret") && kept.contains(WITH_SECRETS));
        assert_eq!((written.hidden, written.requests), (0, 1));
        assert!(kept.find(WITH_SECRETS).unwrap() < 200);
    }

    #[test]
    fn reads_what_it_wrote() {
        let first = traffic(Limits::default());
        let id = fill(&first);
        first.append(id, b"\xff\0", |row| Some(&mut row.request.body));
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("a-secrets.har");
        write_file(&first, &|_| true, &path, Secrets::Keep).unwrap();
        #[cfg(unix)]
        assert!(crate::authority::is_private(&path).unwrap());
        let second = traffic(Limits::default());
        assert_eq!(
            load(&second, &path).unwrap(),
            Loaded {
                requests: 1,
                skipped: 0
            }
        );
        let (one, two) = (first.get(id).unwrap(), second.get(1).unwrap());
        assert_eq!(
            (one.url(), one.status, moment::write(one.started)),
            (two.url(), two.status, moment::write(two.started))
        );
        assert_eq!(
            first.read(&one.request.body, 999).unwrap(),
            second.read(&two.request.body, 999).unwrap()
        );
        assert_eq!(
            first.head(&one.request.head).unwrap().fields,
            second.head(&two.request.head).unwrap().fields
        );
        assert_eq!(
            second.head(&two.answer.head).unwrap().first,
            "HTTP/1.1 201 Made"
        );
        assert_eq!(two.source, Source::File);
    }

    #[test]
    fn a_file_with_secrets_says_so_in_its_name() {
        let traffic = traffic(Limits::default());
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("bug.har");
        let error = write_file(&traffic, &|_| true, &path, Secrets::Keep).unwrap_err();
        assert!(error.to_string().ends_with("Call it bug-with-secrets.har"));
        assert!(!path.exists());
        assert_eq!(name_with_secrets(Path::new("x/Secrets.har")), None);
        assert_eq!(name_with_secrets(Path::new("x")).unwrap(), "x-with-secrets");
        write_file(&traffic, &|_| true, &path, Secrets::Hide).unwrap();
        assert!(matches!(
            write_file(&traffic, &|_| true, Path::new("/none/a.har"), Secrets::Hide),
            Err(HarError::File(..))
        ));
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_hostile_archive_adds_no_lines_and_no_crash() {
        let traffic = traffic(Limits::default());
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("x.har");
        let entries = json!([
            {"request": {"method": "GET", "url": "https://a.test", "headers": [{"name": "A", "value": "b\r\nInjected: 1"}, {"name": "Bad\r\nName", "value": ""}, {"name": "\u{e9}:", "value": ""}]}, "response": {"status": 99999, "statusText": "a\r\nb: c"}},
            {"request": {"method": "GET", "url": "javascript:alert(1)"}},
            {"request": {"method": "G T", "url": "https://a.test/"}},
            {"request": 5}, 7, null,
        ]);
        std::fs::write(&path, json!({"log": {"entries": entries}}).to_string()).unwrap();
        assert_eq!(
            load(&traffic, &path).unwrap(),
            Loaded {
                requests: 1,
                skipped: 5
            }
        );
        let row = traffic.get(1).unwrap();
        let head = traffic.head(&row.request.head).unwrap();
        assert_eq!(head.fields.get("injected"), None);
        assert_eq!(head.fields.text("a"), "b  Injected: 1");
        for wrong in ["", "[]", "{\"log\":{}}", "{\"log\":{\"entries\":5}}"] {
            std::fs::write(&path, wrong).unwrap();
            assert!(
                matches!(load(&traffic, &path), Err(HarError::Damaged(..))),
                "{wrong}"
            );
        }
        assert!(matches!(
            load(&traffic, home.path()),
            Err(HarError::File(..))
        ));
    }

    #[test]
    fn keeps_the_messages_of_a_websocket() {
        let first = traffic(Limits::default());
        let id = first.begin(Start {
            kind: Kind::WebSocket,
            ..begin("/chat")
        });
        for (from_client, kind, body) in [
            (true, FrameKind::Text, &br#"{"token":"abcdef"}"#[..]),
            (false, FrameKind::Binary, b"\x01\x02"),
        ] {
            first.update(id, |row| {
                row.frames.push_back(Frame {
                    from_client,
                    kind,
                    at: 5.0,
                    body: Stored::default(),
                });
            });
            first.append(id, body, |row| {
                row.frames.back_mut().map(|frame| &mut frame.body)
            });
        }
        let (hidden, written) = text(&first, Secrets::Hide);
        assert!(!hidden.contains("abcdef"));
        assert_eq!(written.left_out, 1);
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("secrets.har");
        write_file(&first, &|_| true, &path, Secrets::Keep).unwrap();
        let second = traffic(Limits::default());
        load(&second, &path).unwrap();
        let row = second.get(1).unwrap();
        assert_eq!(
            (row.kind, row.frames.len(), row.frames[1].kind),
            (Kind::WebSocket, 2, FrameKind::Binary)
        );
        assert_eq!(second.read(&row.frames[1].body, 9).unwrap(), b"\x01\x02");
    }
}
