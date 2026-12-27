use std::sync::{Arc, Mutex};

use bytes::Bytes;
use h2::Reason;
use http::{HeaderMap, Request, Response};
use sayswhat_core::proxy::{Edited, Release, Repeat, Scope};
use sayswhat_core::rules::Action;
use sayswhat_core::traffic::{Limits, Side, Source, State, Version};
use tokio::net::{TcpListener, TcpStream};

use crate::support::{After, Identity, Proxy, Server};

type Seen = Arc<Mutex<Vec<(Request<()>, Vec<u8>, Option<HeaderMap>)>>>;

struct New {
    port: u16,
    seen: Seen,
    identity: Identity,
}

/// Answers `/reset` with a reset, `/empty` without a body, and the rest with a body and a trailer.
async fn server(secure: bool) -> New {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a test that works");
    let port = listener.local_addr().expect("a test that works").port();
    let seen: Seen = Arc::default();
    let identity = Identity::new("localhost");
    let acceptor = identity.acceptor(&[b"h2"]);
    let keep = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let (acceptor, keep) = (acceptor.clone(), Arc::clone(&keep));
            tokio::spawn(async move {
                if secure {
                    if let Ok(stream) = acceptor.accept(socket).await {
                        serve(stream, keep).await;
                    }
                } else {
                    serve(socket, keep).await;
                }
            });
        }
    });
    New {
        port,
        seen,
        identity,
    }
}

async fn serve(stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, seen: Seen) {
    let mut connection = h2::server::handshake(stream)
        .await
        .expect("a test that works");
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let seen = Arc::clone(&seen);
        tokio::spawn(async move {
            let (parts, mut body) = request.into_parts();
            let mut all = Vec::new();
            while let Some(Ok(part)) = body.data().await {
                _ = body.flow_control().release_capacity(part.len());
                all.extend_from_slice(&part);
            }
            let trailers = body.trailers().await.unwrap_or_default();
            let path = parts.uri.path().to_owned();
            seen.lock().expect("a test that works").push((
                Request::from_parts(parts, ()),
                all,
                trailers,
            ));
            if path == "/reset" {
                respond.send_reset(Reason::ENHANCE_YOUR_CALM);
                return;
            }
            let mut early = Response::new(());
            *early.status_mut() = http::StatusCode::EARLY_HINTS;
            respond
                .send_informational(early)
                .expect("a test that works");
            let answer = Response::builder()
                .header("set-cookie", "a=1")
                .header("x", "y")
                .header("set-cookie", "b=2")
                .body(())
                .expect("a test that works");
            if path == "/empty" {
                respond
                    .send_response(answer, true)
                    .expect("a test that works");
                return;
            }
            let mut stream = respond
                .send_response(answer, false)
                .expect("a test that works");
            stream
                .send_data(Bytes::from_static(b"hello "), false)
                .expect("a test that works");
            stream
                .send_data(Bytes::from_static(b"world"), false)
                .expect("a test that works");
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().expect("a test that works"));
            stream.send_trailers(trailers).expect("a test that works");
        });
    }
}

type Answer = (Response<()>, Vec<u8>, Option<HeaderMap>);

async fn ask(
    sender: &mut h2::client::SendRequest<Bytes>,
    request: Request<()>,
    body: Option<(&'static [u8], HeaderMap)>,
) -> Result<Answer, h2::Error> {
    *sender = sender.clone().ready().await?;
    let (answer, mut stream) = sender.send_request(request, body.is_none())?;
    if let Some((body, trailers)) = body {
        stream.send_data(Bytes::from_static(body), false)?;
        stream.send_trailers(trailers)?;
    }
    let (parts, mut body) = answer.await?.into_parts();
    let mut all = Vec::new();
    while let Some(part) = body.data().await {
        let part = part?;
        _ = body.flow_control().release_capacity(part.len());
        all.extend_from_slice(&part);
    }
    Ok((Response::from_parts(parts, ()), all, body.trailers().await?))
}

async fn connect(proxy: &Proxy, port: u16) -> h2::client::SendRequest<Bytes> {
    let stream = proxy.secure(port, &[b"h2", b"http/1.1"]).await;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .expect("a test that works");
    tokio::spawn(connection);
    sender
}

fn post(port: u16, path: &str) -> Request<()> {
    Request::post(format!("https://localhost:{port}{path}"))
        .header("te", "trailers")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .header(
            "x-binary",
            http::HeaderValue::from_bytes(b"\xc3\xa9").expect("a test that works"),
        )
        .body(())
        .expect("a test that works")
}

async fn proxy(server: &New) -> Proxy {
    Proxy::with(
        vec![server.identity.certificate.clone()],
        Limits::default(),
        Scope::default(),
    )
    .await
}

#[tokio::test]
async fn passes_fields_bodies_and_trailers() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    let mut trailers = HeaderMap::new();
    trailers.insert("x-sum", "1".parse().unwrap());
    let sent = post(server.port, "/a?b=%7e");
    let (answer, body, end) = ask(
        &mut sender,
        sent.clone(),
        Some((b"message", trailers.clone())),
    )
    .await
    .unwrap();
    assert_eq!(body, b"hello world");
    assert_eq!(end.unwrap()["grpc-status"], "0");
    let cookies: Vec<_> = answer.headers().get_all("set-cookie").iter().collect();
    assert_eq!(cookies, ["a=1", "b=2"]);
    {
        let seen = server.seen.lock().unwrap();
        let (request, body, end) = &seen[0];
        assert_eq!(
            (request.uri(), request.method(), request.headers()),
            (sent.uri(), sent.method(), sent.headers())
        );
        assert_eq!(
            (&body[..], end.as_ref()),
            (&b"message"[..], Some(&trailers))
        );
    }
    let row = proxy.finished(1).await;
    assert_eq!(
        (row.version, row.state.clone(), row.status),
        (Version::Http2, State::Done, 200)
    );
    assert_eq!(proxy.body(&row.request.body), b"message");
    assert_eq!(
        proxy.body(row.answer.trailers.as_ref().unwrap()),
        b"grpc-status: 0\r\n\r\n"
    );
    let head = proxy.engine.traffic().head(&row.request.head).unwrap();
    assert_eq!(head.fields.text(":path"), "/a?b=%7e");

    let get = Request::get(format!("https://localhost:{}/empty", server.port))
        .body(())
        .unwrap();
    assert_eq!(ask(&mut sender, get, None).await.unwrap().1, b"");
    assert!(proxy.finished(2).await.times.connect.is_none());
}

#[tokio::test]
async fn passes_the_reason_of_a_reset() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    let error = ask(
        &mut sender,
        post(server.port, "/reset"),
        Some((b"", HeaderMap::new())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.reason(), Some(Reason::ENHANCE_YOUR_CALM));
    assert!(proxy.failure(1).await.starts_with("the server stopped"));
}

#[tokio::test]
async fn follows_http2_without_encryption() {
    let server = server(false).await;
    let proxy = proxy(&server).await;
    let tunnel: TcpStream = proxy.tunnel("localhost", server.port).await;
    let (mut sender, mut connection) = h2::client::handshake(tunnel).await.unwrap();
    let told = std::future::poll_fn(|context| {
        _ = Future::poll(std::pin::Pin::new(&mut connection), context);
        if connection.max_concurrent_send_streams() == 256 {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    });
    let patience = std::time::Duration::from_secs(5);
    tokio::time::timeout(patience, told).await.unwrap();
    tokio::spawn(connection);
    let request = Request::get(format!("http://localhost:{}/x", server.port))
        .body(())
        .unwrap();
    assert_eq!(
        ask(&mut sender, request, None).await.unwrap().1,
        b"hello world"
    );
    assert_eq!(
        proxy.finished(1).await.url(),
        format!("http://localhost:{}/x", server.port)
    );
}

#[tokio::test]
async fn a_new_rule_makes_an_open_connection_come_again() {
    let server = server(true).await;
    let other = Server::start(
        false,
        b"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nother",
        After::Close,
    )
    .await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    let get = || {
        Request::get(format!("https://localhost:{}/x", server.port))
            .body(())
            .unwrap()
    };
    assert_eq!(
        ask(&mut sender, get(), None).await.unwrap().1,
        b"hello world"
    );
    let to = format!("http://127.0.0.1:{}", other.port());
    proxy.rules(vec![(
        &format!("localhost:{}", server.port),
        Action::Send {
            to,
            keep_host: false,
        },
    )]);
    let mut refused = false;
    for _ in 0..100 {
        if ask(&mut sender, get(), None).await.is_err() {
            refused = true;
            break;
        }
    }
    assert!(refused);
    // The client now speaks HTTP/1, which the other server knows too.
    let stream = proxy.secure(server.port, &[b"h2", b"http/1.1"]).await;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let got = crate::support::talk(stream, b"GET /x HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(got.ends_with(b"other"));
    let sent = String::from_utf8(other.seen()[0].clone()).unwrap();
    assert_eq!(
        sent,
        format!(
            "GET /x HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            other.port()
        )
    );
}

#[tokio::test]
async fn answers_changes_and_blocks() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    let at = |path: &str| format!("localhost:{}{path}", server.port);
    let change = Action::Change {
        side: Side::Answer,
        set: vec![("X".into(), "changed".into())],
        remove: vec!["Set-Cookie".into()],
        status: Some(500),
    };
    let answer = Action::Answer {
        status: 201,
        headers: vec![("X-A".into(), "b".into())],
        file: None,
        text: Some("{}".into()),
    };
    proxy.rules(vec![(&at("/change"), change)]);
    let get = |path: &str| {
        Request::get(format!("https://localhost:{}{path}", server.port))
            .body(())
            .unwrap()
    };
    let (got, body, _) = ask(&mut sender, get("/change"), None).await.unwrap();
    assert_eq!(
        (got.status().as_u16(), &got.headers()["x"], body),
        (
            500,
            &"changed".parse::<http::HeaderValue>().unwrap(),
            b"hello world".to_vec()
        )
    );
    assert!(got.headers().get("set-cookie").is_none());
    let row = proxy.finished(1).await;
    assert_eq!(row.changed.len(), 1);
    let before = proxy
        .engine
        .traffic()
        .head(row.answer.original.as_ref().unwrap())
        .unwrap();
    assert_eq!(before.fields.text(":status"), "200");

    let mut only_new = {
        proxy.rules(vec![
            (&at("/made"), answer),
            (&at("/blocked"), Action::Block {}),
        ]);
        let stream = proxy.secure(server.port, &[b"h2"]).await;
        let (sender, connection) = h2::client::handshake(stream).await.unwrap();
        tokio::spawn(connection);
        sender
    };
    let (got, body, _) = ask(&mut only_new, get("/made"), None).await.unwrap();
    assert_eq!((got.status().as_u16(), &body[..]), (201, &b"{}"[..]));
    assert_eq!(got.headers()["content-type"], "application/json");
    assert!(ask(&mut only_new, get("/blocked"), None).await.is_err());
    assert_eq!(proxy.failure(3).await, "blocked by a rule");
}

#[tokio::test]
async fn sends_a_request_again() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let repeat = Repeat {
        method: "PUT".into(),
        url: format!("https://localhost:{}/again", server.port),
        headers: vec![("X-One".into(), "1".into())],
        body: b"new body".to_vec(),
        http2: true,
    };
    let id = proxy.engine.repeat(repeat).await.unwrap();
    let row = proxy.finished(id).await;
    assert_eq!(
        (row.source, row.version, row.status),
        (Source::Repeat, Version::Http2, 200)
    );
    assert_eq!(proxy.body(&row.answer.body), b"hello world");
    let seen = server.seen.lock().unwrap();
    assert_eq!(
        (&seen[0].1[..], &seen[0].0.headers()["x-one"]),
        (&b"new body"[..], &"1".parse::<http::HeaderValue>().unwrap())
    );
}

fn hold(side: Side) -> Action {
    Action::Hold { side }
}

#[tokio::test]
async fn holds_both_messages_until_a_person_changed_them() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    proxy.rules(vec![("*", hold(Side::Request)), ("*", hold(Side::Answer))]);
    let request = post(server.port, "/old");
    let asked =
        tokio::spawn(
            async move { ask(&mut sender, request, Some((b"old", HeaderMap::new()))).await },
        );
    let row = proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    assert_eq!(proxy.body(&row.request.body), b"old");
    let edited = Edited {
        line: Some(("PUT".into(), "/new".into())),
        status: None,
        headers: vec![
            (":authority".into(), "other.test".into()),
            ("X-Hand".into(), "1".into()),
            ("Content-Length".into(), "999".into()),
        ],
        body: Some(b"new body".to_vec()),
    };
    assert!(
        proxy
            .engine
            .holds()
            .release(1, Release::Change(Box::new(edited)))
    );
    let row = proxy
        .until(1, |row| row.state == State::Held(Side::Answer))
        .await;
    assert_eq!(proxy.body(&row.answer.body), b"hello world");
    let edited = Edited {
        line: None,
        status: Some(418),
        headers: vec![("X-Made".into(), "2".into())],
        body: Some(b"changed".to_vec()),
    };
    assert!(
        proxy
            .engine
            .holds()
            .release(1, Release::Change(Box::new(edited)))
    );
    let (answer, body, _) = asked.await.unwrap().unwrap();
    assert_eq!(
        (answer.status().as_u16(), &body[..]),
        (418, &b"changed"[..])
    );
    assert_eq!(answer.headers()["content-length"], "7");
    let seen = server.seen.lock().unwrap();
    let (request, body, _) = &seen[0];
    assert_eq!(
        (request.method().as_str(), &body[..]),
        ("PUT", &b"new body"[..])
    );
    assert_eq!(request.uri().to_string(), "https://other.test/new");
    assert_eq!(
        (
            &request.headers()["x-hand"],
            &request.headers()["content-length"]
        ),
        (&http::HeaderValue::from(1), &http::HeaderValue::from(8))
    );
}

#[tokio::test]
async fn held_messages_go_on_or_are_dropped() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    proxy.rules(vec![("*", hold(Side::Request)), ("*", hold(Side::Answer))]);
    let mut other = sender.clone();
    let mut trailers = HeaderMap::new();
    trailers.insert("x-sum", "1".parse().unwrap());
    let (request, sent) = (post(server.port, "/x"), trailers.clone());
    let asked = tokio::spawn(async move { ask(&mut sender, request, Some((b"same", sent))).await });
    proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    proxy.engine.holds().release(1, Release::Go);
    proxy
        .until(1, |row| row.state == State::Held(Side::Answer))
        .await;
    proxy.engine.holds().release(1, Release::Go);
    let (_, body, end) = asked.await.unwrap().unwrap();
    assert_eq!(
        (&body[..], end.unwrap()["grpc-status"].as_bytes()),
        (&b"hello world"[..], &b"0"[..])
    );
    assert_eq!(server.seen.lock().unwrap()[0].2, Some(trailers));

    let request = post(server.port, "/y");
    let asked =
        tokio::spawn(async move { ask(&mut other, request, Some((b"", HeaderMap::new()))).await });
    proxy
        .until(2, |row| row.state == State::Held(Side::Request))
        .await;
    proxy.engine.holds().release(2, Release::Drop);
    assert!(asked.await.unwrap().is_err());
    assert_eq!(proxy.failure(2).await, "dropped by hand");
    assert_eq!(server.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_client_that_gives_up_is_seen() {
    let proxy = Proxy::with(Vec::new(), Limits::default(), Scope::default()).await;
    let closed = Server::start(false, b"never", b"", After::Close).await;
    proxy.rules(vec![
        ("*", hold(Side::Request)),
        ("*/never", Action::Block {}),
    ]);
    let stream = proxy.secure(closed.port(), &[b"h2"]).await;
    let (sender, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let mut sender = sender.ready().await.unwrap();
    let request = Request::get("https://localhost/x").body(()).unwrap();
    let (_, mut stream) = sender.send_request(request, true).unwrap();
    proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    stream.send_reset(Reason::CANCEL);
    assert_eq!(proxy.failure(1).await, "the program cancelled the request");
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_named() {
    let server = server(true).await;
    let proxy = Proxy::with(Vec::new(), Limits::default(), Scope::default()).await;
    let stream = proxy.secure(server.port, &[b"h2"]).await;
    let (mut sender, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let get = Request::get(format!("https://localhost:{}/", server.port))
        .body(())
        .unwrap();
    let (answer, body, _) = ask(&mut sender, get, None).await.unwrap();
    assert_eq!(answer.status().as_u16(), 502);
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("the certificate of localhost")
    );
}

#[tokio::test]
async fn slows_down() {
    let server = server(true).await;
    let proxy = proxy(&server).await;
    let mut sender = connect(&proxy, server.port).await;
    proxy.rules(vec![(
        "*",
        Action::Slow {
            wait_ms: 100,
            bytes_per_second: 100,
        },
    )]);
    let clock = std::time::Instant::now();
    let get = Request::get(format!("https://localhost:{}/", server.port))
        .body(())
        .unwrap();
    assert_eq!(ask(&mut sender, get, None).await.unwrap().1, b"hello world");
    assert!(clock.elapsed() >= std::time::Duration::from_millis(200));
}
