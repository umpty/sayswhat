//! Passes HTTP/2 on, one task per request.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use h2::client::SendRequest;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use super::hold::{EDITABLE, Edited, Release};
use super::http1::{
    message, note_body, note_by_hand, note_changes, note_head, open, refusal, replace_body,
};
use super::{Client, H2};
use crate::head::{Field, Fields, LIMIT};
use crate::rules::{Made, Plan};
use crate::traffic::{Kind, Side, State, Tls, Version, plain_head};
use crate::upstream::{ConnectTimes, Connection, Stream, Target};

const WINDOW: u32 = 1024 * 1024;
const STREAMS: u32 = 256;

/// The connection to one server, which all requests of a client share.
struct Server {
    sender: SendRequest<Bytes>,
    address: std::net::SocketAddr,
    tls: Option<Arc<Tls>>,
    fresh: Option<ConnectTimes>,
}

/// The server that was reached last, or why the first one was not.
type Reached = (Option<(Target, Server)>, Option<String>);

/// What the requests of one client connection have in common.
struct Shared {
    client: Client,
    target: Target,
    /// Whether the connection was made before it was known where requests go.
    settled: bool,
    server: Mutex<Reached>,
}

/// Answers whether there was any request.
pub(super) async fn serve(
    client: Client,
    stream: Box<dyn Stream>,
    target: Target,
    link: Option<Result<Connection, String>>,
) -> bool {
    let settled = link.is_some();
    let server = match link {
        Some(Ok(connection)) => match greet(connection).await {
            Ok(server) => (Some((target.clone(), server)), None),
            Err(why) => (None, Some(why)),
        },
        Some(Err(why)) => (None, Some(why)),
        None => (None, None),
    };
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(WINDOW)
        .initial_connection_window_size(WINDOW * 4)
        .max_concurrent_streams(STREAMS)
        .max_header_list_size(u32::try_from(LIMIT).unwrap_or(u32::MAX));
    let mut rules = client.shared.rules.subscribe();
    let Ok(mut connection) = builder.handshake::<_, Bytes>(stream).await else {
        return false;
    };
    let shared = Arc::new(Shared {
        client,
        target,
        settled,
        server: Mutex::new(server),
    });
    let mut requests = JoinSet::new();
    let mut watching = true;
    let mut any = false;
    loop {
        tokio::select! {
            accepted = connection.accept() => match accepted {
                Some(Ok((request, respond))) => {
                    any = true;
                    requests.spawn(exchange(Arc::clone(&shared), request, respond));
                }
                Some(Err(_)) | None => break,
            },
            changed = rules.changed(), if watching => {
                watching = changed.is_ok();
                if settled && rules.borrow_and_update().may_replace(&shared.target) {
                    // The client comes back on a new connection, on which the rule can be followed.
                    connection.graceful_shutdown();
                }
            }
            Some(_) = requests.join_next() => {}
        }
    }
    any
}

async fn greet(connection: Connection) -> Result<Server, String> {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .initial_window_size(WINDOW)
        .initial_connection_window_size(WINDOW * 4)
        .max_header_list_size(u32::try_from(LIMIT).unwrap_or(u32::MAX));
    let (sender, driver) = builder
        .handshake::<_, Bytes>(connection.stream)
        .await
        .map_err(|error| format!("the server does not speak HTTP/2: {error}"))?;
    tokio::spawn(driver);
    Ok(Server {
        sender,
        address: connection.address,
        tls: connection.tls,
        fresh: Some(connection.times),
    })
}

fn fields_of(map: &HeaderMap) -> impl Iterator<Item = Field> {
    map.iter().map(|(name, value)| {
        Field::new(
            Bytes::copy_from_slice(name.as_str().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        )
    })
}

fn map_of(fields: &Fields) -> Result<HeaderMap, String> {
    let mut map = HeaderMap::with_capacity(fields.0.len());
    for field in fields
        .0
        .iter()
        .filter(|field| !field.name.starts_with(b":"))
    {
        let name = HeaderName::from_bytes(&field.name).map_err(|_| "a header has no valid name")?;
        let value =
            HeaderValue::from_bytes(&field.value).map_err(|_| "a header has no valid value")?;
        map.append(name, value);
    }
    // These belong to HTTP/1 and end the request with an error in HTTP/2.
    for name in [
        "connection",
        "transfer-encoding",
        "upgrade",
        "keep-alive",
        "proxy-connection",
    ] {
        map.remove(name);
    }
    Ok(map)
}

/// The request as it goes out.
struct Outgoing {
    method: String,
    scheme: String,
    authority: String,
    path: String,
    fields: Fields,
    ready: Bytes,
    /// Whether what was read already is the whole body.
    whole: bool,
    trailers: Option<HeaderMap>,
}

impl Outgoing {
    fn all(&self) -> Fields {
        let mut fields = vec![
            Field::new(":method", self.method.clone()),
            Field::new(":scheme", self.scheme.clone()),
            Field::new(":authority", self.authority.clone()),
            Field::new(":path", self.path.clone()),
        ];
        fields.extend(self.fields.0.iter().cloned());
        Fields(fields)
    }

    fn build(&self) -> Result<Request<()>, String> {
        let uri = http::Uri::builder()
            .scheme(self.scheme.as_str())
            .authority(self.authority.as_str())
            .path_and_query(self.path.as_str())
            .build()
            .map_err(|error| error.to_string())?;
        let mut request = Request::builder()
            .method(self.method.as_str())
            .uri(uri)
            .version(http::Version::HTTP_2)
            .body(())
            .map_err(|error| error.to_string())?;
        *request.headers_mut() = map_of(&self.fields)?;
        Ok(request)
    }
}

/// Why an exchange stopped.
enum Stop {
    /// Tell the client with this code.
    Reset(Reason, String),
    /// Nothing was sent yet, so the client can get a page.
    Refuse(String),
    /// The client may send it again on another connection, and does that by itself.
    Again,
}

fn stopped(error: &h2::Error, who: &str) -> Stop {
    let reason = error.reason().unwrap_or(Reason::INTERNAL_ERROR);
    Stop::Reset(reason, format!("{who} stopped: {error}"))
}

async fn exchange(
    shared: Arc<Shared>,
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
) {
    let client = &shared.client;
    let (parts, mut body) = request.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map_or("*", http::uri::PathAndQuery::as_str);
    let mut outgoing = Outgoing {
        method: parts.method.as_str().to_owned(),
        scheme: parts
            .uri
            .scheme_str()
            .unwrap_or(shared.target.scheme())
            .to_owned(),
        authority: parts.uri.authority().map_or_else(
            || {
                let host = parts
                    .headers
                    .get("host")
                    .and_then(|host| host.to_str().ok());
                host.map_or_else(|| shared.target.authority(), ToOwned::to_owned)
            },
            ToString::to_string,
        ),
        path: path.to_owned(),
        fields: Fields(fields_of(&parts.headers).collect()),
        ready: Bytes::new(),
        whole: body.is_end_stream(),
        trailers: None,
    };
    let id = client.begin(
        Kind::Http,
        &outgoing.method,
        &shared.target,
        &outgoing.path,
        Version::Http2,
    );
    note(client, id, Side::Request, &outgoing.all());
    let result = run(&shared, id, &mut outgoing, &mut body, &mut respond).await;
    let traffic = &client.shared.traffic;
    match result {
        Ok(()) => {
            traffic.update(id, |row| row.finish(State::Done));
        }
        Err(Stop::Again) => {
            client.fail(id, "asked to come again, because a rule changed");
            respond.send_reset(Reason::REFUSED_STREAM);
        }
        Err(Stop::Reset(reason, why)) => {
            client.fail(id, why);
            respond.send_reset(reason);
        }
        Err(Stop::Refuse(why)) => {
            client.fail(id, why.clone());
            let (head, text) = refusal(502, &why);
            let mut answer = Response::new(());
            *answer.status_mut() = http::StatusCode::BAD_GATEWAY;
            *answer.headers_mut() = map_of(&head.fields).unwrap_or_default();
            if let Ok(mut stream) = respond.send_response(answer, false) {
                _ = send(&mut stream, text, 0).await;
                _ = stream.send_data(Bytes::new(), true);
            }
        }
    }
}

fn note(client: &Client, id: u64, side: Side, fields: &Fields) {
    note_head(client, id, side, &plain_head(fields), fields);
}

async fn run(
    shared: &Shared,
    id: u64,
    outgoing: &mut Outgoing,
    body: &mut RecvStream,
    respond: &mut SendResponse<Bytes>,
) -> Result<(), Stop> {
    let client = &shared.client;
    let url = format!(
        "{}://{}{}",
        shared.target.scheme(),
        shared.target.authority(),
        outgoing.path
    );
    let plan = client.rules().plan(&outgoing.method, &url);
    note_changes(client, id, &plan);
    if plan.send.is_some() && shared.settled {
        return Err(Stop::Again);
    }
    if !plan.request.is_empty() {
        plan.request.apply(&mut outgoing.fields);
        if let Some(host) = outgoing.fields.get("host") {
            outgoing.authority = String::from_utf8_lossy(host).into_owned();
            outgoing.fields.remove("host");
        }
        note(client, id, Side::Request, &outgoing.all());
    }
    if plan.hold_request {
        let gone = "the program cancelled the request";
        hold_request(client, id, outgoing, body, respond)
            .await?
            .ok_or_else(|| Stop::Reset(Reason::CANCEL, gone.into()))?;
    }
    if !plan.wait.is_zero() {
        tokio::time::sleep(plan.wait).await;
    }
    if plan.block {
        return Err(Stop::Reset(
            Reason::INTERNAL_ERROR,
            "blocked by a rule".into(),
        ));
    }
    if let Some(made) = &plan.answer {
        return answer(client, id, &outgoing.method, made, &plan, body, respond).await;
    }
    let target = match &plan.send {
        Some((other, keep_host)) => {
            if !keep_host {
                outgoing.authority = other.authority();
            }
            other.scheme().clone_into(&mut outgoing.scheme);
            note(client, id, Side::Request, &outgoing.all());
            other
        }
        None => &shared.target,
    };
    let sender = reach(shared, target, id).await.map_err(Stop::Refuse)?;
    relay(client, id, sender, outgoing, &plan, body, respond).await
}

/// Gives a sender for this server, over a new connection when the old one has ended.
async fn reach(shared: &Shared, target: &Target, id: u64) -> Result<SendRequest<Bytes>, String> {
    let mut server = shared.server.lock().await;
    if let Some(why) = server.1.take() {
        return Err(why);
    }
    let usable = match &server.0 {
        Some((known, link)) if known == target => link.sender.clone().ready().await.ok(),
        _ => None,
    };
    let sender = if let Some(sender) = usable {
        sender
    } else {
        let versions: &[Vec<u8>] = if target.secure { &[H2.to_vec()] } else { &[] };
        let connection = shared
            .client
            .connect(target, versions)
            .await
            .map_err(|error| error.to_string())?;
        if target.secure && connection.version.as_deref() != Some(H2) {
            return Err(format!(
                "{target} does not speak HTTP/2, and the program speaks nothing else"
            ));
        }
        let link = greet(connection).await?;
        let sender = link
            .sender
            .clone()
            .ready()
            .await
            .map_err(|error| error.to_string())?;
        server.0 = Some((target.clone(), link));
        sender
    };
    if let Some((_, link)) = &mut server.0 {
        let fresh = link.fresh.take();
        shared.client.shared.traffic.update(id, |row| {
            row.server = Some(link.address);
            row.tls.clone_from(&link.tls);
            if let Some(times) = fresh {
                row.times.resolve = Some(times.resolve);
                row.times.connect = Some(times.connect);
                row.times.secure = times.secure;
            }
        });
    }
    Ok(sender)
}

/// Reads a body up to a limit, and answers whether that was all of it.
async fn collect(
    client: &Client,
    id: u64,
    side: Side,
    body: &mut RecvStream,
) -> Result<(Bytes, bool, Option<HeaderMap>), h2::Error> {
    let mut all = BytesMut::new();
    let mut note = note_body(client, id, side);
    while all.len() < EDITABLE {
        match body.data().await {
            Some(part) => {
                let part = part?;
                _ = body.flow_control().release_capacity(part.len());
                note(&part);
                all.extend_from_slice(&part);
            }
            None => return Ok((all.freeze(), true, body.trailers().await?)),
        }
    }
    Ok((all.freeze(), body.is_end_stream(), None))
}

async fn hold_request(
    client: &Client,
    id: u64,
    outgoing: &mut Outgoing,
    body: &mut RecvStream,
    respond: &mut SendResponse<Bytes>,
) -> Result<Option<()>, Stop> {
    let collected = collect(client, id, Side::Request, body)
        .await
        .map_err(|error| stopped(&error, "the program"))?;
    (outgoing.ready, outgoing.whole, outgoing.trailers) = collected;
    let release = tokio::select! {
        release = client.shared.holds.wait(&client.shared.traffic, id, Side::Request) => release,
        _ = std::future::poll_fn(|context| respond.poll_reset(context)) => return Ok(None),
    };
    match release {
        Release::Go => {}
        Release::Drop => {
            return Err(Stop::Reset(
                Reason::INTERNAL_ERROR,
                "dropped by hand".into(),
            ));
        }
        Release::Change(edited) => {
            if let Some((method, path)) = &edited.line {
                outgoing.method.clone_from(method);
                outgoing.path.clone_from(path);
            }
            let new = edited.body.clone().filter(|_| outgoing.whole);
            outgoing.fields = edited_fields(&edited, &outgoing.fields, new.as_deref());
            if let Some(host) = edited.headers.iter().find(|(name, _)| name == ":authority") {
                outgoing.authority.clone_from(&host.1);
            }
            note(client, id, Side::Request, &outgoing.all());
            if let Some(new) = new {
                replace_body(client, id, Side::Request, &new);
                outgoing.ready = new.into();
            }
            client.shared.traffic.update(id, |row| {
                row.method = outgoing.method.clone().into();
                row.path = outgoing.path.clone().into();
            });
            note_by_hand(client, id);
        }
    }
    Ok(Some(()))
}

fn edited_fields(edited: &Edited, before: &Fields, body: Option<&[u8]>) -> Fields {
    let mut fields = Fields(
        edited
            .headers
            .iter()
            .filter(|(name, _)| !name.starts_with(':'))
            .map(|(name, value)| Field::new(name.to_ascii_lowercase(), value.clone()))
            .collect(),
    );
    fields.remove("content-length");
    if let Some(body) = body {
        fields.remove("content-encoding");
        fields.set("content-length", body.len().to_string());
    } else if let Some(length) = before.get("content-length") {
        fields.set("content-length", length.clone());
    }
    fields
}

async fn answer(
    client: &Client,
    id: u64,
    method: &str,
    made: &Made,
    plan: &Plan,
    body: &mut RecvStream,
    respond: &mut SendResponse<Bytes>,
) -> Result<(), Stop> {
    let mut nothing = note_body(client, id, Side::Request);
    while let Some(part) = body.data().await {
        let part = part.map_err(|error| stopped(&error, "the program"))?;
        _ = body.flow_control().release_capacity(part.len());
        nothing(&part);
    }
    let (mut fields, mut source, length) = open(made).map_err(Stop::Refuse)?;
    plan.reply.apply(&mut fields);
    let status = plan.reply.status.unwrap_or(made.status);
    let empty = method == "HEAD" || matches!(status, 204 | 304) || length == 0;
    if !matches!(status, 204 | 304) {
        fields.set("content-length", length.to_string());
    }
    for field in &mut fields.0 {
        field.name = field.name.to_ascii_lowercase().into();
    }
    let response = respond_with(client, id, status, &fields)?;
    let mut stream = respond
        .send_response(response, empty)
        .map_err(|error| stopped(&error, "the program"))?;
    if empty {
        return Ok(());
    }
    let mut note = note_body(client, id, Side::Answer);
    let mut left = length;
    while left > 0 {
        let part = source
            .next(left)
            .await
            .map_err(|error| Stop::Reset(Reason::INTERNAL_ERROR, error.to_string()))?;
        note(&part);
        left -= part.len() as u64;
        send(&mut stream, part, plan.bytes_per_second)
            .await
            .map_err(|error| stopped(&error, "the program"))?;
    }
    stream
        .send_data(Bytes::new(), true)
        .map_err(|error| stopped(&error, "the program"))
}

/// Notes the head of an answer and makes it.
fn respond_with(
    client: &Client,
    id: u64,
    status: u16,
    fields: &Fields,
) -> Result<Response<()>, Stop> {
    let mut all = vec![Field::new(":status", status.to_string())];
    all.extend(fields.0.iter().cloned());
    note(client, id, Side::Answer, &Fields(all));
    client.shared.traffic.update(id, |row| {
        row.status = status;
        let now = row.elapsed();
        row.times.answered.get_or_insert(now);
    });
    let mut response = Response::new(());
    *response.status_mut() =
        http::StatusCode::from_u16(status).map_err(|error| Stop::Refuse(error.to_string()))?;
    *response.headers_mut() = map_of(fields).map_err(Stop::Refuse)?;
    Ok(response)
}

/// Sends when the other side has room for it.
async fn send(stream: &mut SendStream<Bytes>, mut data: Bytes, rate: u64) -> Result<(), h2::Error> {
    let step = if rate == 0 {
        usize::MAX
    } else {
        usize::try_from(rate / 20).unwrap_or(usize::MAX).max(1)
    };
    while !data.is_empty() {
        stream.reserve_capacity(data.len().min(step));
        let room = std::future::poll_fn(|context| stream.poll_capacity(context)).await;
        let room = room.unwrap_or(Err(Reason::CANCEL.into()))?;
        if room == 0 {
            continue;
        }
        stream.send_data(data.split_to(room.min(data.len()).min(step)), false)?;
        if rate > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    Ok(())
}

/// Passes on a body and its trailers as they come.
async fn pass(
    client: &Client,
    id: u64,
    side: Side,
    rate: u64,
    from: &mut RecvStream,
    to: &mut SendStream<Bytes>,
) -> Result<(), h2::Error> {
    let mut note = note_body(client, id, side);
    while let Some(part) = from.data().await {
        let part = part?;
        let length = part.len();
        note(&part);
        send(to, part, rate).await?;
        _ = from.flow_control().release_capacity(length);
    }
    finish(client, id, side, from.trailers().await?, to)
}

fn finish(
    client: &Client,
    id: u64,
    side: Side,
    trailers: Option<HeaderMap>,
    to: &mut SendStream<Bytes>,
) -> Result<(), h2::Error> {
    let Some(trailers) = trailers else {
        return to.send_data(Bytes::new(), true);
    };
    let stored = client
        .shared
        .traffic
        .store(&plain_head(&Fields(fields_of(&trailers).collect())));
    client
        .shared
        .traffic
        .update(id, |row| message(row, side).trailers = Some(stored));
    to.send_trailers(trailers)
}

async fn relay(
    client: &Client,
    id: u64,
    mut sender: SendRequest<Bytes>,
    outgoing: &mut Outgoing,
    plan: &Plan,
    body: &mut RecvStream,
    respond: &mut SendResponse<Bytes>,
) -> Result<(), Stop> {
    let traffic = &client.shared.traffic;
    let request = outgoing.build().map_err(Stop::Refuse)?;
    let ends = outgoing.whole && outgoing.ready.is_empty() && outgoing.trailers.is_none();
    let (mut answer, mut to_server) = sender
        .send_request(request, ends)
        .map_err(|error| stopped(&error, "the server"))?;
    let (ready, whole, trailers) = (
        std::mem::take(&mut outgoing.ready),
        outgoing.whole,
        outgoing.trailers.take(),
    );
    let up = async {
        if !ends {
            send(&mut to_server, ready, plan.bytes_per_second).await?;
            if whole {
                finish(client, id, Side::Request, trailers, &mut to_server)?;
            } else {
                pass(
                    client,
                    id,
                    Side::Request,
                    plan.bytes_per_second,
                    body,
                    &mut to_server,
                )
                .await?;
            }
        }
        traffic.update(id, |row| row.times.sent = Some(row.elapsed()));
        Ok::<(), h2::Error>(())
    };
    let down = async {
        let response = loop {
            let step = std::future::poll_fn(|context| {
                use std::task::Poll;
                if let Poll::Ready(Some(early)) = answer.poll_informational(context) {
                    return Poll::Ready(Step::Early(early));
                }
                if let Poll::Ready(response) = std::pin::Pin::new(&mut answer).poll(context) {
                    return Poll::Ready(Step::Answer(response));
                }
                respond.poll_reset(context).map(|_| Step::Reset)
            });
            match step.await {
                Step::Early(Ok(early)) => _ = respond.send_informational(early),
                Step::Early(Err(error)) | Step::Answer(Err(error)) => {
                    return Err(stopped(&error, "the server"));
                }
                Step::Answer(Ok(response)) => break response,
                Step::Reset => {
                    return Err(Stop::Reset(
                        Reason::CANCEL,
                        "the program cancelled the request".into(),
                    ));
                }
            }
        };
        pass_answer(client, id, plan, response, respond).await
    };
    let result = {
        tokio::pin!(up, down);
        let mut sent = false;
        loop {
            tokio::select! {
                result = &mut down => break result,
                result = &mut up, if !sent => {
                    sent = true;
                    if let Err(error) = result
                        && !error.is_reset()
                    {
                        break Err(stopped(&error, "the program"));
                    }
                }
            }
        }
    };
    if let Err(Stop::Reset(reason, _)) = &result {
        to_server.send_reset(*reason);
    }
    result
}

enum Step {
    Early(Result<Response<()>, h2::Error>),
    Answer(Result<Response<RecvStream>, h2::Error>),
    Reset,
}

async fn pass_answer(
    client: &Client,
    id: u64,
    plan: &Plan,
    response: Response<RecvStream>,
    respond: &mut SendResponse<Bytes>,
) -> Result<(), Stop> {
    let (parts, mut body) = response.into_parts();
    let mut fields = Fields(fields_of(&parts.headers).collect());
    let mut status = parts.status.as_u16();
    let mut answer = respond_with(client, id, status, &fields)?;
    if !plan.reply.is_empty() {
        plan.reply.apply(&mut fields);
        for field in &mut fields.0 {
            field.name = field.name.to_ascii_lowercase().into();
        }
        status = plan.reply.status.unwrap_or(status);
        answer = respond_with(client, id, status, &fields)?;
    }
    if plan.hold_answer {
        let collected = collect(client, id, Side::Answer, &mut body).await;
        let (mut ready, whole, trailers) =
            collected.map_err(|error| stopped(&error, "the server"))?;
        let release = tokio::select! {
            release = client.shared.holds.wait(&client.shared.traffic, id, Side::Answer) => release,
            _ = std::future::poll_fn(|context| respond.poll_reset(context)) => {
                return Err(Stop::Reset(Reason::CANCEL, "the program cancelled the request".into()));
            }
        };
        match release {
            Release::Go => {}
            Release::Drop => {
                return Err(Stop::Reset(
                    Reason::INTERNAL_ERROR,
                    "dropped by hand".into(),
                ));
            }
            Release::Change(edited) => {
                let new = edited.body.clone().filter(|_| whole);
                let fields = edited_fields(&edited, &fields, new.as_deref());
                answer = respond_with(client, id, edited.status.unwrap_or(status), &fields)?;
                if let Some(new) = new {
                    replace_body(client, id, Side::Answer, &new);
                    ready = new.into();
                }
                note_by_hand(client, id);
            }
        }
        let mut stream = respond
            .send_response(answer, false)
            .map_err(|error| stopped(&error, "the program"))?;
        send(&mut stream, ready, plan.bytes_per_second)
            .await
            .map_err(|error| stopped(&error, "the program"))?;
        return if whole {
            finish(client, id, Side::Answer, trailers, &mut stream)
        } else {
            pass(
                client,
                id,
                Side::Answer,
                plan.bytes_per_second,
                &mut body,
                &mut stream,
            )
            .await
        }
        .map_err(|error| stopped(&error, "the connection"));
    }
    let ends = body.is_end_stream();
    let mut stream = respond
        .send_response(answer, ends)
        .map_err(|error| stopped(&error, "the program"))?;
    if ends {
        return Ok(());
    }
    pass(
        client,
        id,
        Side::Answer,
        plan.bytes_per_second,
        &mut body,
        &mut stream,
    )
    .await
    .map_err(|error| stopped(&error, "the connection"))
}
