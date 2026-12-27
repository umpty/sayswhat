//! Passes HTTP/1 on, byte for byte unless a rule or a person changes something.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

use super::hold::{EDITABLE, Edited, Release};
use super::pages;
use super::wire::{Broken, Wire, collect, fill, pass, read_head, write};
use super::{Client, H1};
use crate::body::Body;
use crate::frames::{Compression, Event, Frames};
use crate::head::{Fields, Framing, Head, HeadError, request_line, status_line};
use crate::rules::{Content, Made, Plan, media_of, open_file, split_port};
use crate::traffic::{Exchange, Frame, Kind, Side, State, Stored, Tls, Version};
use crate::upstream::{Connection, Target};

/// Messages of one WebSocket that stay in the list.
const FRAMES: usize = 10_000;
const LEFTOVER: usize = 64 * 1024;
const LATE: Duration = Duration::from_secs(60);

/// A connection to a server.
struct Link {
    target: Target,
    wire: Wire,
    connection: Option<Fresh>,
    address: std::net::SocketAddr,
    tls: Option<Arc<Tls>>,
}

/// The times of a connection that has not carried a request yet.
struct Fresh(crate::upstream::ConnectTimes);

impl Link {
    fn new(target: Target, connection: Connection) -> Self {
        Self {
            target,
            wire: Wire::new(connection.stream),
            connection: Some(Fresh(connection.times)),
            address: connection.address,
            tls: connection.tls,
        }
    }
}

/// Where the requests of a client go.
enum Route {
    /// Each request names its server.
    Open,
    /// All go to the server of the tunnel.
    Fixed(Target),
}

/// Reads requests that each name their server, as a client without a tunnel sends them.
pub(super) async fn serve_open(client: Client, wire: Wire, first: Head) {
    serve(client, wire, Route::Open, Some(first), None, None).await;
}

/// Reads requests inside a tunnel. Answers whether there was any.
pub(super) async fn serve_fixed(
    client: Client,
    wire: Wire,
    target: Target,
    link: Option<Result<Connection, String>>,
) -> bool {
    let (link, problem) = match link {
        Some(Ok(connection)) => (Some(Link::new(target.clone(), connection)), None),
        Some(Err(problem)) => (None, Some(problem)),
        None => (None, None),
    };
    serve(client, wire, Route::Fixed(target), None, link, problem).await
}

/// What happens to the connection of the client after an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Continue,
    /// End it so that the client knows nothing is missing.
    Close,
    /// End it without a word, because something is missing.
    Abort,
}

async fn serve(
    client: Client,
    mut wire: Wire,
    route: Route,
    mut first: Option<Head>,
    mut link: Option<Link>,
    mut problem: Option<String>,
) -> bool {
    let mut any = false;
    loop {
        let head = match first.take() {
            Some(head) => Ok(Some(head)),
            None => next_head(&mut wire, &mut link).await,
        };
        let head = match head {
            Ok(Some(head)) => head,
            Ok(None) => break,
            Err(Broken::Head(error)) => {
                refuse(&mut wire, 400, &error.to_string()).await;
                break;
            }
            Err(_) => return any,
        };
        any = true;
        if matches!(route, Route::Open) && serve_own(&client, &mut wire, &head).await {
            break;
        }
        let Some((target, path, head)) = address(&route, head) else {
            refuse(&mut wire, 400, "the request names no server").await;
            break;
        };
        let next = exchange(
            &client,
            &mut wire,
            &mut link,
            &mut problem,
            &route,
            target,
            path,
            head,
        )
        .await;
        match next {
            Next::Continue => {}
            Next::Close => break,
            Next::Abort => return any,
        }
    }
    wire.close().await;
    any
}

/// Waits for the next request, and notices when the server ends its idle connection first.
async fn next_head(wire: &mut Wire, link: &mut Option<Link>) -> Result<Option<Head>, Broken> {
    loop {
        if let Some(head) = Head::take(&mut wire.buffer)? {
            return Ok(Some(head));
        }
        let from_client = match link {
            Some(server) if server.wire.buffer.len() < LEFTOVER => tokio::select! {
                read = wire.fill() => Some(read),
                read = server.wire.fill() => {
                    if read.unwrap_or(0) > 0 {
                        continue;
                    }
                    None
                }
            },
            _ => Some(wire.fill().await),
        };
        match from_client {
            Some(read) => {
                if read.map_err(Broken::Read)? == 0 {
                    return if wire.buffer.is_empty() {
                        Ok(None)
                    } else {
                        Err(Broken::CutHead)
                    };
                }
            }
            None => {
                // Without a proxy the client would see this end too. What a server says before it
                // ends an idle connection is for the client.
                if let Some(ended) = link.take()
                    && wire.buffer.is_empty()
                {
                    _ = wire.stream.write_all(&ended.wire.buffer).await;
                    return Ok(None);
                }
            }
        }
    }
}

/// Finds the server and the path, and makes the first line as a server expects it.
fn address(route: &Route, mut head: Head) -> Option<(Target, String, Head)> {
    let (method, wanted, minor) = request_line(&head.first).ok()?;
    match route {
        Route::Fixed(target) => {
            let path = absolute(wanted).map_or_else(|| wanted.to_owned(), |(_, _, path)| path);
            Some((target.clone(), path, head))
        }
        Route::Open => {
            let (secure, authority, path) = absolute(wanted)?;
            let (host, port) = split_port(authority, if secure { 443 } else { 80 })?;
            let path = match path.as_str() {
                "" if method == "OPTIONS" => "*".to_owned(),
                path if path.starts_with('/') => path.to_owned(),
                path => format!("/{path}"),
            };
            head.first = Bytes::from(format!("{method} {path} HTTP/1.{minor}"));
            head.fields.remove("proxy-connection");
            head.fields.remove("proxy-authorization");
            let target = Target {
                secure,
                host,
                port,
                via: None,
            };
            Some((target, path, head))
        }
    }
}

/// Splits `http://host/path` into its parts.
fn absolute(wanted: &str) -> Option<(bool, &str, String)> {
    let (scheme, rest) = wanted.split_once("://")?;
    let secure = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some((secure, &rest[..end], rest[end..].to_owned()))
}

/// Answers with the page of the proxy, when the request is for it.
pub(super) async fn serve_own(client: &Client, wire: &mut Wire, head: &Head) -> bool {
    let Ok((method @ ("GET" | "HEAD"), wanted, _)) = request_line(&head.first) else {
        return false;
    };
    let own = client.reach.own;
    let path = match absolute(wanted) {
        Some((false, authority, path))
            if split_port(authority, 80) == Some((own.ip().to_string(), own.port())) =>
        {
            path
        }
        None if wanted.starts_with('/') => wanted.to_owned(),
        _ => return false,
    };
    let path = if path.is_empty() { "/" } else { &path };
    let authority = super::read(&client.shared.authority);
    let (status, media, more, body) = pages::page(&authority, path, &own.to_string());
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{more}X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        reason(status),
        body.len()
    );
    _ = wire.stream.write_all(head.as_bytes()).await;
    if method == "GET" {
        _ = wire.stream.write_all(&body).await;
    }
    true
}

/// Answers with a line of text from the proxy itself.
pub(super) async fn refuse(wire: &mut Wire, status: u16, why: &str) {
    let answer = refusal(status, why);
    _ = wire.stream.write_all(&answer.0.to_bytes()).await;
    _ = wire.stream.write_all(&answer.1).await;
    _ = wire.stream.flush().await;
}

pub(super) fn refusal(status: u16, why: &str) -> (Head, Bytes) {
    let body = Bytes::from(format!("sayswhat: {why}\n"));
    let fields = Fields(vec![
        crate::head::Field::new("Content-Type", "text/plain; charset=utf-8"),
        crate::head::Field::new("X-Content-Type-Options", "nosniff"),
        crate::head::Field::new("Content-Length", body.len().to_string()),
        crate::head::Field::new("Connection", "close"),
    ]);
    (
        Head::new(format!("HTTP/1.1 {status} {}", reason(status)), fields),
        body,
    )
}

pub(super) fn reason(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("Unknown")
}

fn says_close(fields: &Fields, minor: u8) -> bool {
    fields.has_word("connection", "close")
        || minor == 0 && !fields.has_word("connection", "keep-alive")
}

/// Notes a head in the list, before it goes out.
pub(super) fn note_head(client: &Client, id: u64, side: Side, bytes: &[u8], fields: &Fields) {
    let stored = client.shared.traffic.store(bytes);
    let media = fields.text("content-type");
    client.shared.traffic.update(id, |row| {
        let message = message(row, side);
        if message.head.length > 0 {
            let before = std::mem::replace(&mut message.head, stored);
            message.original.get_or_insert(before);
        } else {
            message.head = stored;
        }
        message.media = media.into();
    });
}

pub(super) fn message(row: &mut Exchange, side: Side) -> &mut crate::traffic::Message {
    match side {
        Side::Request => &mut row.request,
        Side::Answer => &mut row.answer,
    }
}

pub(super) fn note_body(client: &Client, id: u64, side: Side) -> impl FnMut(&[u8]) + Send {
    let traffic = Arc::clone(&client.shared.traffic);
    move |bytes| traffic.append(id, bytes, |row| Some(&mut message(row, side).body))
}

/// Replaces what was noted of a body by what a person made of it.
pub(super) fn replace_body(client: &Client, id: u64, side: Side, body: &[u8]) {
    client
        .shared
        .traffic
        .update(id, |row| message(row, side).body = Stored::default());
    note_body(client, id, side)(body);
}

fn note_trailers(client: &Client, id: u64, side: Side, body: &Body) {
    if !body.trailers().is_empty() {
        let stored = client.shared.traffic.store(body.trailers());
        client
            .shared
            .traffic
            .update(id, |row| message(row, side).trailers = Some(stored));
    }
}

pub(super) fn note_changes(client: &Client, id: u64, plan: &Plan) {
    if !plan.names.is_empty() {
        client
            .shared
            .traffic
            .update(id, |row| row.changed.clone_from(&plan.names));
    }
}

pub(super) fn note_by_hand(client: &Client, id: u64) {
    client
        .shared
        .traffic
        .update(id, |row| row.changed.push("by hand".into()));
}

/// The first line and the fields after a person changed them. A new body comes with its length.
fn edited_head(head: &Head, edited: &Edited, first: Bytes) -> Head {
    let mut fields = edited.fields();
    if let Some(body) = &edited.body {
        for name in [
            "transfer-encoding",
            "content-encoding",
            "content-length",
            "trailer",
        ] {
            fields.remove(name);
        }
        fields.set("Content-Length", body.len().to_string());
    } else {
        // The body goes on as it was, so what tells its length has to stay true.
        for name in ["transfer-encoding", "content-length"] {
            fields.remove(name);
            fields
                .0
                .extend(head.fields.0.iter().filter(|field| field.is(name)).cloned());
        }
    }
    Head::new(first, fields)
}

/// What is sent of a body: the part that was read already, and the rest as it comes.
struct Outgoing {
    head: Head,
    ready: Bytes,
    body: Body,
}

#[expect(
    clippy::too_many_arguments,
    reason = "the state of one connection, which the caller owns"
)]
async fn exchange(
    client: &Client,
    wire: &mut Wire,
    link: &mut Option<Link>,
    problem: &mut Option<String>,
    route: &Route,
    target: Target,
    path: String,
    head: Head,
) -> Next {
    let Ok((method, _, minor)) = request_line(&head.first) else {
        return Next::Close;
    };
    let method = method.to_owned();
    let version = if minor == 0 {
        Version::Http10
    } else {
        Version::Http11
    };
    let id = client.begin(Kind::Http, &method, &target, &path, version);
    note_sent(client, id, &head);
    let framing = match Framing::of_request(&head.fields) {
        Ok(framing) => framing,
        Err(error) => return give_up(client, wire, id, 400, error.to_string()).await,
    };
    let plan = client.rules().plan(
        &method,
        &format!("{}://{}{path}", target.scheme(), target.authority()),
    );
    note_changes(client, id, &plan);
    let waits_for_go = head.fields.has_word("expect", "100-continue");
    let mut outgoing = Outgoing {
        head,
        ready: Bytes::new(),
        body: Body::new(framing),
    };
    if !plan.request.is_empty() {
        plan.request.apply(&mut outgoing.head.fields);
        note_sent(client, id, &outgoing.head);
    }
    let mut method = method;
    if plan.hold_request {
        match hold_request(client, wire, id, &mut outgoing, waits_for_go).await {
            Ok(Some(changed)) => method = changed,
            Ok(None) => {}
            Err(why) => {
                client.fail(id, why);
                return Next::Abort;
            }
        }
    }
    if !plan.wait.is_zero() {
        tokio::time::sleep(plan.wait).await;
    }
    if plan.block {
        client.fail(id, "blocked by a rule");
        return Next::Abort;
    }
    if let Some(made) = &plan.answer {
        return answer(
            client,
            wire,
            id,
            &method,
            made,
            outgoing,
            waits_for_go,
            &plan,
        )
        .await;
    }
    let sent_to = match &plan.send {
        Some((other, keep_host)) => {
            if !keep_host {
                outgoing.head.fields.set("Host", other.authority());
                note_sent(client, id, &outgoing.head);
            }
            other.clone()
        }
        None => target,
    };
    let server = match reach(client, link, problem, &sent_to, id).await {
        Ok(server) => server,
        Err(why) => return give_up(client, wire, id, 502, why).await,
    };
    let next = relay(client, wire, server, id, &method, outgoing, &plan).await;
    if next.1 {
        *link = None;
    }
    match (next.0, route) {
        // A client that asked for the end, or was told of it, waits for it.
        (Next::Continue, Route::Open) if next.2 => Next::Close,
        (next, _) => next,
    }
}

/// Tells the client why nothing can be sent.
async fn give_up(client: &Client, wire: &mut Wire, id: u64, status: u16, why: String) -> Next {
    refuse(wire, status, &why).await;
    client.fail(id, why);
    Next::Close
}

fn note_sent(client: &Client, id: u64, head: &Head) {
    note_head(client, id, Side::Request, &head.to_bytes(), &head.fields);
}

async fn hold_request(
    client: &Client,
    wire: &mut Wire,
    id: u64,
    outgoing: &mut Outgoing,
    waits_for_go: bool,
) -> Result<Option<String>, String> {
    if waits_for_go && !outgoing.body.is_done() {
        _ = wire
            .stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await;
        _ = wire.stream.flush().await;
        outgoing.head.fields.remove("expect");
    }
    let note = note_body(client, id, Side::Request);
    let collected = collect(
        &mut wire.stream,
        &mut wire.buffer,
        &mut outgoing.body,
        EDITABLE,
        note,
    )
    .await
    .map_err(|error| error.to_string())?;
    outgoing.ready = collected.raw.into();
    let release = tokio::select! {
        release = client.shared.holds.wait(&client.shared.traffic, id, Side::Request) => release,
        () = gone(&mut wire.stream, &mut wire.buffer) => return Err("the program ended the connection".into()),
    };
    match release {
        Release::Go => Ok(None),
        Release::Drop => Err("dropped by hand".into()),
        Release::Change(mut edited) => {
            if !collected.whole {
                edited.body = None;
            }
            let (method, path) = edited
                .line
                .clone()
                .ok_or("the changed request has no first line")?;
            let first = format!("{method} {path} HTTP/1.1");
            request_line(first.as_bytes()).map_err(|error| error.to_string())?;
            outgoing.head = edited_head(&outgoing.head, &edited, first.into());
            note_sent(client, id, &outgoing.head);
            if let Some(body) = edited.body {
                replace_body(client, id, Side::Request, &body);
                outgoing.ready = body.into();
            }
            client.shared.traffic.update(id, |row| {
                row.method = method.clone().into();
                row.path = path.into();
            });
            note_by_hand(client, id);
            Ok(Some(method))
        }
    }
}

/// Ends when the other side ends the connection.
async fn gone(reader: &mut (impl AsyncRead + Unpin), buffer: &mut BytesMut) {
    loop {
        if buffer.len() > LEFTOVER {
            return std::future::pending().await;
        }
        if fill(reader, buffer).await.unwrap_or(0) == 0 {
            return;
        }
    }
}

/// Gives the connection to this server, a new one when there is none.
async fn reach<'a>(
    client: &Client,
    link: &'a mut Option<Link>,
    problem: &mut Option<String>,
    target: &Target,
    id: u64,
) -> Result<&'a mut Link, String> {
    if let Some(why) = problem.take() {
        return Err(why);
    }
    if link.as_ref().is_none_or(|link| link.target != *target) {
        *link = None;
        let versions: &[Vec<u8>] = if target.secure { &[H1.to_vec()] } else { &[] };
        let connection = client
            .connect(target, versions)
            .await
            .map_err(|error| error.to_string())?;
        *link = Some(Link::new(target.clone(), connection));
    }
    let link = link.as_mut().ok_or("no connection")?;
    let fresh = link.connection.take();
    client.shared.traffic.update(id, |row| {
        row.server = Some(link.address);
        row.tls.clone_from(&link.tls);
        if let Some(Fresh(times)) = fresh {
            row.times.resolve = Some(times.resolve);
            row.times.connect = Some(times.connect);
            row.times.secure = times.secure;
        }
    });
    Ok(link)
}

/// Answers without a server.
#[expect(
    clippy::too_many_arguments,
    reason = "everything that is known of one request"
)]
async fn answer(
    client: &Client,
    wire: &mut Wire,
    id: u64,
    method: &str,
    made: &Made,
    mut outgoing: Outgoing,
    waits_for_go: bool,
    plan: &Plan,
) -> Next {
    let old = request_line(&outgoing.head.first)
        .is_ok_and(|(_, _, minor)| says_close(&outgoing.head.fields, minor));
    let mut next = if old { Next::Close } else { Next::Continue };
    if waits_for_go && !outgoing.body.is_done() {
        next = Next::Close;
    } else {
        let note = note_body(client, id, Side::Request);
        let mut nowhere = tokio::io::sink();
        let read = pass(
            &mut wire.stream,
            &mut wire.buffer,
            &mut outgoing.body,
            &mut nowhere,
            0,
            note,
        )
        .await;
        if let Err(error) = read {
            client.fail(id, error.to_string());
            return Next::Abort;
        }
    }
    let (mut fields, mut source, length) = match open(made) {
        Ok(opened) => opened,
        Err(why) => {
            client.fail(id, why.clone());
            refuse(wire, 502, &why).await;
            return Next::Close;
        }
    };
    plan.reply.apply(&mut fields);
    if !matches!(made.status, 204 | 304) {
        fields.set("Content-Length", length.to_string());
    }
    if next == Next::Close {
        fields.set("Connection", "close");
    }
    let status = plan.reply.status.unwrap_or(made.status);
    let head = Head::new(format!("HTTP/1.1 {status} {}", reason(status)), fields);
    note_head(client, id, Side::Answer, &head.to_bytes(), &head.fields);
    client.shared.traffic.update(id, |row| {
        row.status = status;
        row.times.answered = Some(row.elapsed());
    });
    let sent = async {
        write(&mut wire.stream, &head.to_bytes(), 0).await?;
        if method != "HEAD" && !matches!(status, 204 | 304) {
            let mut note = note_body(client, id, Side::Answer);
            let mut left = length;
            while left > 0 {
                let part = source.next(left).await.map_err(Broken::Read)?;
                note(&part);
                write(&mut wire.stream, &part, plan.bytes_per_second).await?;
                left -= part.len() as u64;
            }
        }
        wire.stream.flush().await.map_err(Broken::Write)
    };
    match sent.await {
        Ok(()) => {
            client
                .shared
                .traffic
                .update(id, |row| row.finish(State::Done));
            next
        }
        Err(error) => {
            client.fail(id, error.to_string());
            Next::Abort
        }
    }
}

/// The body of a made answer, read piece by piece.
pub(super) enum Reader {
    Bytes(Bytes),
    File(tokio::fs::File),
}

impl Reader {
    pub(super) async fn next(&mut self, left: u64) -> std::io::Result<Bytes> {
        match self {
            Self::Bytes(bytes) => Ok(std::mem::take(bytes)),
            Self::File(file) => {
                let size = usize::try_from(left).unwrap_or(usize::MAX).min(64 * 1024);
                let mut part = vec![0; size];
                let read = file.read(&mut part).await?;
                if read == 0 {
                    return Err(std::io::Error::other(
                        "the file became shorter while it was read",
                    ));
                }
                part.truncate(read);
                Ok(part.into())
            }
        }
    }
}

pub(super) fn open(made: &Made) -> Result<(Fields, Reader, u64), String> {
    let mut fields = Fields::default();
    for (name, value) in &made.headers {
        if !crate::rules::is_framing(name) {
            fields
                .0
                .push(crate::head::Field::new(name.clone(), value.clone()));
        }
    }
    match &made.content {
        Content::Bytes(bytes) => {
            if fields.get("content-type").is_none() && !bytes.is_empty() {
                let json = serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_ok();
                let media = if json {
                    "application/json"
                } else {
                    "text/plain; charset=utf-8"
                };
                fields.set("Content-Type", media);
            }
            Ok((fields, Reader::Bytes(bytes.clone()), bytes.len() as u64))
        }
        Content::File(path) => {
            let (file, length) =
                open_file(path).map_err(|error| format!("{}: {error}", path.display()))?;
            if fields.get("content-type").is_none() {
                fields.set("Content-Type", media_of(path));
            }
            Ok((
                fields,
                Reader::File(tokio::fs::File::from_std(file)),
                length,
            ))
        }
    }
}

/// How both directions of an exchange ended.
struct Ended {
    result: Result<End, Failure>,
    /// The answer was complete, and the rest of the request never came.
    late: bool,
    /// The client ended its side after its request.
    gone: bool,
}

/// How the answer ended.
enum End {
    Whole {
        closes: bool,
        until_close: bool,
    },
    /// Both sides speak something else from here.
    Switched(Box<Head>),
}

/// Sends the request and passes the answer back, both at the same time. Answers what to do next,
/// whether the connection to the server is used up, and whether one side said that it ends here.
async fn relay(
    client: &Client,
    wire: &mut Wire,
    link: &mut Link,
    id: u64,
    method: &str,
    outgoing: Outgoing,
    plan: &Plan,
) -> (Next, bool, bool) {
    let traffic = &client.shared.traffic;
    let asked = outgoing.head.fields.clone();
    let old =
        request_line(&outgoing.head.first).is_ok_and(|(_, _, minor)| says_close(&asked, minor));
    let ended = both(client, wire, link, id, method, outgoing, plan).await;
    match ended.result {
        Ok(_) if ended.late => {
            traffic.update(id, |row| row.finish(State::Done));
            (Next::Close, true, true)
        }
        Ok(End::Whole {
            closes,
            until_close,
        }) => {
            traffic.update(id, |row| row.finish(State::Done));
            let next = if until_close || ended.gone {
                Next::Close
            } else {
                Next::Continue
            };
            (next, until_close, closes || old)
        }
        Ok(End::Switched(head)) => {
            switch(client, wire, link, id, &asked, &head).await;
            (Next::Close, true, true)
        }
        Err(Failure::Server(why)) => {
            client.fail(id, why);
            (Next::Abort, true, true)
        }
        Err(Failure::Client(why)) => {
            client.fail(id, format!("the program stopped: {why}"));
            (Next::Abort, true, true)
        }
        Err(Failure::Refused(why)) => {
            client.fail(id, why.clone());
            refuse(wire, 502, &why).await;
            (Next::Close, true, true)
        }
    }
}

async fn both(
    client: &Client,
    wire: &mut Wire,
    link: &mut Link,
    id: u64,
    method: &str,
    outgoing: Outgoing,
    plan: &Plan,
) -> Ended {
    let sent = (AtomicBool::new(false), Notify::new());
    let (mut from_client, mut to_client) = tokio::io::split(&mut wire.stream);
    let (mut from_server, mut to_server) = tokio::io::split(&mut link.wire.stream);
    let up = async {
        let mut body = outgoing.body;
        let mut writer = tokio::io::BufWriter::with_capacity(16 * 1024, &mut to_server);
        write(&mut writer, &outgoing.head.to_bytes(), 0).await?;
        write(&mut writer, &outgoing.ready, plan.bytes_per_second).await?;
        let note = note_body(client, id, Side::Request);
        pass(
            &mut from_client,
            &mut wire.buffer,
            &mut body,
            &mut writer,
            plan.bytes_per_second,
            note,
        )
        .await?;
        note_trailers(client, id, Side::Request, &body);
        client
            .shared
            .traffic
            .update(id, |row| row.times.sent = Some(row.elapsed()));
        sent.0.store(true, Ordering::Release);
        sent.1.notify_one();
        gone(&mut from_client, &mut wire.buffer).await;
        // The server decides what the end of the client means for a request that is running.
        _ = writer.shutdown().await;
        Ok::<(), Broken>(())
    };
    let down = down(
        client,
        id,
        method,
        plan,
        &mut from_server,
        &mut link.wire.buffer,
        &mut to_client,
    );
    tokio::pin!(up, down);
    let mut up_ended = None;
    let result = loop {
        tokio::select! {
            result = &mut down => break result,
            result = &mut up, if up_ended.is_none() => {
                if let Err(error @ (Broken::Cut | Broken::Head(_) | Broken::Read(_))) = &result {
                    break Err(Failure::Client(error.to_string()));
                }
                up_ended = Some(result);
            }
        }
    };
    // A server that stopped reading leaves a part of the request unread.
    let mut late = matches!(up_ended, Some(Err(_)));
    if result.is_ok() && up_ended.is_none() && !sent.0.load(Ordering::Acquire) {
        // The answer came before the request was complete. The rest still belongs to it.
        let rest = async {
            tokio::select! {
                result = &mut up => result.is_ok(),
                () = sent.1.notified() => true,
            }
        };
        late = !tokio::time::timeout(LATE, rest).await.unwrap_or(false);
    }
    Ended {
        result,
        late,
        gone: matches!(up_ended, Some(Ok(()))),
    }
}

enum Failure {
    /// The server stopped halfway, which the client has to notice too.
    Server(String),
    Client(String),
    /// Nothing went to the client yet, so it can be told.
    Refused(String),
}

fn of_server(error: &Broken) -> Failure {
    match error {
        Broken::Write(error) => Failure::Client(error.to_string()),
        other => Failure::Server(format!("the server stopped: {other}")),
    }
}

/// Reads the head of the answer, and passes on what a server says before it.
async fn first_answer(
    server: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    to_client: &mut (impl AsyncWrite + Unpin),
) -> Result<(Head, u16, u8), Failure> {
    let no_http = |error: HeadError| {
        Failure::Refused(format!("the server does not answer as HTTP does: {error}"))
    };
    loop {
        let head = match read_head(server, buffer).await {
            Ok(Some(head)) => head,
            Ok(None) => {
                let why = "the server ended the connection without an answer";
                return Err(Failure::Server(why.into()));
            }
            Err(Broken::Head(error)) => return Err(no_http(error)),
            Err(error) => return Err(of_server(&error)),
        };
        let (status, _, minor) = status_line(&head.first).map_err(no_http)?;
        let last = !(100..200).contains(&status);
        if last {
            return Ok((head, status, minor));
        }
        write(to_client, &head.to_bytes(), 0)
            .await
            .map_err(|error| of_server(&error))?;
        to_client
            .flush()
            .await
            .map_err(|error| Failure::Client(error.to_string()))?;
        if status == 101 {
            return Ok((head, status, minor));
        }
    }
}

/// An answer on its way to the client.
struct Incoming {
    head: Head,
    minor: u8,
    status: u16,
    /// What was read of the body before it goes on.
    ready: Bytes,
    body: Body,
    until_close: bool,
}

async fn down(
    client: &Client,
    id: u64,
    method: &str,
    plan: &Plan,
    server: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    to_client: &mut (impl AsyncWrite + Unpin),
) -> Result<End, Failure> {
    let traffic = &client.shared.traffic;
    let (head, status, minor) = first_answer(server, buffer, to_client).await?;
    note_head(client, id, Side::Answer, &head.to_bytes(), &head.fields);
    traffic.update(id, |row| {
        row.status = status;
        row.times.answered = Some(row.elapsed());
    });
    if status == 101 {
        return Ok(End::Switched(Box::new(head)));
    }
    let framing = Framing::of_answer(method, status, &head.fields).map_err(|error| {
        Failure::Refused(format!("the server does not answer as HTTP does: {error}"))
    })?;
    let closes = says_close(&head.fields, minor);
    let mut answer = Incoming {
        head,
        minor,
        status,
        ready: Bytes::new(),
        body: Body::new(framing),
        until_close: framing == Framing::Close,
    };
    if !plan.reply.is_empty() {
        plan.reply.apply(&mut answer.head.fields);
        if let Some(status) = plan.reply.status {
            answer.head.first = format!("HTTP/1.{minor} {status} {}", reason(status)).into();
            answer.status = status;
            traffic.update(id, |row| row.status = status);
        }
        let head = &answer.head;
        note_head(client, id, Side::Answer, &head.to_bytes(), &head.fields);
    }
    if plan.hold_answer {
        hold_answer(client, id, &mut answer, server, buffer).await?;
    }
    let mut writer = tokio::io::BufWriter::with_capacity(16 * 1024, to_client);
    let rate = plan.bytes_per_second;
    let note = note_body(client, id, Side::Answer);
    let passed = async {
        write(&mut writer, &answer.head.to_bytes(), 0).await?;
        write(&mut writer, &answer.ready, rate).await?;
        pass(server, buffer, &mut answer.body, &mut writer, rate, note).await
    };
    passed.await.map_err(|error| of_server(&error))?;
    note_trailers(client, id, Side::Answer, &answer.body);
    Ok(End::Whole {
        closes,
        until_close: answer.until_close,
    })
}

async fn hold_answer(
    client: &Client,
    id: u64,
    answer: &mut Incoming,
    server: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
) -> Result<(), Failure> {
    let traffic = &client.shared.traffic;
    let note = note_body(client, id, Side::Answer);
    let collected = collect(server, buffer, &mut answer.body, EDITABLE, note)
        .await
        .map_err(|error| of_server(&error))?;
    answer.ready = collected.raw.into();
    match client.shared.holds.wait(traffic, id, Side::Answer).await {
        Release::Go => Ok(()),
        Release::Drop => Err(Failure::Server("dropped by hand".into())),
        Release::Change(mut edited) => {
            if !collected.whole {
                edited.body = None;
            }
            let status = edited.status.unwrap_or(answer.status);
            let first = format!("HTTP/1.{} {status} {}", answer.minor, reason(status));
            answer.head = edited_head(&answer.head, &edited, first.into());
            let head = &answer.head;
            note_head(client, id, Side::Answer, &head.to_bytes(), &head.fields);
            traffic.update(id, |row| row.status = status);
            if let Some(new) = edited.body {
                replace_body(client, id, Side::Answer, &new);
                answer.ready = new.into();
                answer.until_close = false;
            }
            note_by_hand(client, id);
            Ok(())
        }
    }
}

/// Passes on what follows after both sides agreed to speak something else.
async fn switch(
    client: &Client,
    wire: &mut Wire,
    link: &mut Link,
    id: u64,
    asked: &Fields,
    answer: &Head,
) {
    let traffic = &client.shared.traffic;
    let socket =
        answer.fields.has_word("upgrade", "websocket") && asked.has_word("upgrade", "websocket");
    traffic.update(id, |row| {
        row.kind = if socket {
            Kind::WebSocket
        } else {
            Kind::Tunnel
        }
    });
    let packed = Compression::of(&answer.fields);
    let mut up = socket.then(|| Frames::new(packed.map(|packed| packed.client_fresh)));
    let mut down = socket.then(|| Frames::new(packed.map(|packed| packed.server_fresh)));
    let (mut from_client, mut to_client) = tokio::io::split(&mut wire.stream);
    let (mut from_server, mut to_server) = tokio::io::split(&mut link.wire.stream);
    let result = tokio::try_join!(
        stream(
            client,
            id,
            true,
            &mut up,
            &mut from_client,
            &mut wire.buffer,
            &mut to_server
        ),
        stream(
            client,
            id,
            false,
            &mut down,
            &mut from_server,
            &mut link.wire.buffer,
            &mut to_client
        ),
    );
    traffic.update(id, |row| {
        row.finish(match result {
            Ok(_) => State::Done,
            Err(error) => State::Failed(error.to_string()),
        });
    });
}

async fn stream(
    client: &Client,
    id: u64,
    from_client: bool,
    frames: &mut Option<Frames>,
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    writer: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<()> {
    let traffic = &client.shared.traffic;
    loop {
        if buffer.is_empty() && fill(reader, buffer).await? == 0 {
            return writer.shutdown().await;
        }
        let some = buffer.split();
        traffic.update(id, |row| {
            let side = if from_client {
                &mut row.request
            } else {
                &mut row.answer
            };
            side.body.length += some.len() as u64;
        });
        if let Some(frames) = frames {
            frames.feed(&some, |event| note_frame(client, id, from_client, &event));
        }
        writer.write_all(&some).await?;
        writer.flush().await?;
    }
}

fn note_frame(client: &Client, id: u64, from_client: bool, event: &Event<'_>) {
    let traffic = &client.shared.traffic;
    match event {
        Event::Start(kind) => {
            traffic.update(id, |row| {
                if row.frames.len() >= FRAMES {
                    row.frames.pop_front();
                    row.frames_dropped += 1;
                }
                let at = row.elapsed();
                row.frames.push_back(Frame {
                    from_client,
                    kind: *kind,
                    at,
                    body: Stored::default(),
                });
            });
        }
        Event::Content { control, bytes } => traffic.append(id, bytes, |row| {
            let is_open = |frame: &&mut Frame| {
                frame.from_client == from_client && frame.kind.is_control() == *control
            };
            row.frames
                .iter_mut()
                .rev()
                .find(is_open)
                .map(|frame| &mut frame.body)
        }),
        Event::End => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(route: &Route, first: &str) -> Option<(String, String, String)> {
        let head = Head::new(first.to_owned(), Fields::default());
        let (target, path, head) = address(route, head)?;
        Some((
            target.to_string(),
            path,
            String::from_utf8_lossy(&head.first).into_owned(),
        ))
    }

    #[test]
    fn makes_the_line_a_server_expects() {
        for (first, target, line) in [
            (
                "GET http://A.test/x?y HTTP/1.1",
                "a.test:80",
                "GET /x?y HTTP/1.1",
            ),
            ("GET http://a.test HTTP/1.0", "a.test:80", "GET / HTTP/1.0"),
            (
                "GET http://a.test?x HTTP/1.1",
                "a.test:80",
                "GET /?x HTTP/1.1",
            ),
            (
                "OPTIONS http://a.test:81 HTTP/1.1",
                "a.test:81",
                "OPTIONS * HTTP/1.1",
            ),
            (
                "GET https://[::1]:8443/ HTTP/1.1",
                "[::1]:8443",
                "GET / HTTP/1.1",
            ),
        ] {
            let found = parts(&Route::Open, first).unwrap();
            assert_eq!(
                (found.0.as_str(), found.2.as_str()),
                (target, line),
                "{first}"
            );
        }
        for wrong in [
            "GET / HTTP/1.1",
            "GET ftp://a.test/ HTTP/1.1",
            "GET http:///x HTTP/1.1",
            "GET http://u:p@a.test/ HTTP/1.1",
        ] {
            assert!(parts(&Route::Open, wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn leaves_the_line_in_a_tunnel_alone() {
        let target = Target {
            secure: true,
            host: "a.test".into(),
            port: 443,
            via: None,
        };
        let route = Route::Fixed(target);
        let found = parts(&route, "GET https://other.test/x HTTP/1.1").unwrap();
        assert_eq!(
            found,
            (
                "a.test:443".into(),
                "/x".into(),
                "GET https://other.test/x HTTP/1.1".into()
            )
        );
    }

    #[test]
    fn an_edited_head_tells_the_true_length() {
        let head = Head::new(
            "POST / HTTP/1.1",
            Fields(vec![
                crate::head::Field::new("Transfer-Encoding", "chunked"),
                crate::head::Field::new("Content-Encoding", "gzip"),
            ]),
        );
        let headers = vec![
            ("Content-Length".to_owned(), "9999".to_owned()),
            ("Content-Encoding".into(), "gzip".into()),
        ];
        let keep = Edited {
            headers: headers.clone(),
            ..Edited::default()
        };
        let fields = edited_head(&head, &keep, "POST / HTTP/1.1".into()).fields;
        assert_eq!(
            (
                fields.text("transfer-encoding"),
                fields.get("content-length")
            ),
            ("chunked".into(), None)
        );
        let new = Edited {
            headers,
            body: Some(b"abc".to_vec()),
            ..Edited::default()
        };
        let fields = edited_head(&head, &new, "POST / HTTP/1.1".into()).fields;
        assert_eq!(
            (
                fields.text("content-length"),
                fields.get("content-encoding")
            ),
            ("3".into(), None)
        );
    }
}
