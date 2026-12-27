use std::time::{Duration, Instant};

use sayswhat_core::proxy::{Edited, Release, Repeat};
use sayswhat_core::rules::Action;
use sayswhat_core::traffic::{Side, Source, State};
use tokio::io::AsyncWriteExt;

use crate::support::{After, Proxy, Server, read_until, talk, write_file};

const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nX-A: 1\r\nX-B:  2\r\nContent-Length: 5\r\n\r\nhello";

async fn ask(proxy: &Proxy, port: u16, path: &str) -> String {
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nX-Keep:  me\r\nConnection: close\r\n\r\n");
    String::from_utf8(talk(proxy.tunnel("localhost", port).await, request.as_bytes()).await)
        .expect("a test that works")
}

#[tokio::test]
async fn changes_only_what_the_rule_names() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let change = |side, status| Action::Change {
        side,
        set: vec![("X-New".into(), "n".into())],
        remove: vec!["x-a".into(), "host".into()],
        status,
    };
    proxy.rules(vec![
        ("*", change(Side::Request, None)),
        ("*", change(Side::Answer, Some(503))),
    ]);
    let got = ask(&proxy, server.port(), "/").await;
    assert_eq!(
        got,
        "HTTP/1.1 503 Service Unavailable\r\nX-B:  2\r\nContent-Length: 5\r\nX-New: n\r\n\r\nhello"
    );
    let sent = String::from_utf8(server.seen()[0].clone()).unwrap();
    assert_eq!(
        sent,
        "GET / HTTP/1.1\r\nX-Keep:  me\r\nConnection: close\r\nX-New: n\r\n\r\n"
    );
    let row = proxy.finished(1).await;
    assert_eq!((row.changed.len(), row.status), (2, 503));
    assert!(ANSWER.starts_with(&proxy.body(row.answer.original.as_ref().unwrap())));
}

#[tokio::test]
async fn answers_from_a_file_without_the_server() {
    let home = tempfile::tempdir().unwrap();
    let file = write_file(home.path(), "a.json", b"{\"a\":1}");
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let proxy = Proxy::start(&[]).await;
    let answer = |file| Action::Answer {
        status: 200,
        headers: Vec::new(),
        file: Some(file),
        text: None,
    };
    proxy.rules(vec![
        (&format!("localhost:{closed}/a"), answer(file)),
        (
            &format!("localhost:{closed}/none"),
            answer(home.path().join("none.json")),
        ),
    ]);
    let stream = proxy.secure(closed, &[b"h2", b"http/1.1"]).await;
    let got = talk(stream, b"GET /a HTTP/1.1\r\n\r\nGET /none HTTP/1.1\r\n\r\n").await;
    let got = String::from_utf8(got).unwrap();
    assert!(got.starts_with("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}HTTP/1.1 502"), "{got}");
    assert!(got.contains("none.json"));
    assert_eq!(proxy.finished(1).await.state, State::Done);
    assert!(proxy.failure(2).await.contains("none.json"));
}

#[tokio::test]
async fn an_answer_to_head_has_a_length_and_no_body() {
    let proxy = Proxy::start(&[]).await;
    proxy.rules(vec![(
        "*",
        Action::Answer {
            status: 200,
            headers: Vec::new(),
            file: None,
            text: Some("text".into()),
        },
    )]);
    let request = b"HEAD http://a.test/ HTTP/1.1\r\n\r\nHEAD http://a.test/ HTTP/1.1\r\nConnection: close\r\n\r\n";
    let got = String::from_utf8(talk(proxy.connect().await, request).await).unwrap();
    assert_eq!(got.matches("HTTP/1.1 200 OK\r\n").count(), 2, "{got}");
    assert!(got.ends_with("\r\n\r\n") && !got.contains("\r\n\r\ntext"));
    let row = proxy.finished(1).await;
    assert_eq!(row.answer.body.length, 0);
    assert_eq!(
        proxy
            .engine
            .traffic()
            .head(&row.answer.head)
            .unwrap()
            .fields
            .text("content-length"),
        "4"
    );
}

#[tokio::test]
async fn slows_down() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    proxy.rules(vec![(
        "*",
        Action::Slow {
            wait_ms: 200,
            bytes_per_second: 50,
        },
    )]);
    let clock = Instant::now();
    assert!(ask(&proxy, server.port(), "/").await.ends_with("hello"));
    assert!(
        clock.elapsed() >= Duration::from_millis(280),
        "{:?}",
        clock.elapsed()
    );
}

#[tokio::test]
async fn blocks_without_reaching_the_server() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    proxy.rules(vec![("*/no", Action::Block {})]);
    assert_eq!(ask(&proxy, server.port(), "/no").await, "");
    assert!(ask(&proxy, server.port(), "/yes").await.ends_with("hello"));
    assert_eq!(server.seen().len(), 1);
}

#[tokio::test]
async fn holds_a_request_until_a_person_changed_it() {
    let server = Server::start(false, b"new", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    proxy.rules(vec![(
        "*",
        Action::Hold {
            side: Side::Request,
        },
    )]);
    let mut stream = proxy.tunnel("localhost", server.port()).await;
    stream.write_all(b"POST /old HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nold\r\n0\r\n\r\n").await.unwrap();
    let row = proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    assert_eq!(proxy.body(&row.request.body), b"old");
    assert_eq!(server.seen(), [] as [Vec<u8>; 0]);
    let edited = Edited {
        line: Some(("PUT".into(), "/new".into())),
        status: None,
        headers: vec![("Host".into(), "x".into()), ("X-Hand".into(), "1".into())],
        body: Some(b"new".to_vec()),
    };
    assert!(
        proxy
            .engine
            .holds()
            .release(1, Release::Change(Box::new(edited)))
    );
    assert!(!proxy.engine.holds().release(1, Release::Go));
    assert_eq!(read_until(&mut stream, b"hello").await, ANSWER);
    assert_eq!(
        server.seen()[0],
        b"PUT /new HTTP/1.1\r\nHost: x\r\nX-Hand: 1\r\nContent-Length: 3\r\n\r\nnew"
    );
    let row = proxy.finished(1).await;
    assert_eq!(
        (&*row.method, &*row.path, row.changed.len()),
        ("PUT", "/new", 2)
    );
}

#[tokio::test]
async fn a_held_message_that_goes_on_is_the_same() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    proxy.rules(vec![
        (
            "*",
            Action::Hold {
                side: Side::Request,
            },
        ),
        ("*", Action::Hold { side: Side::Answer }),
    ]);
    let request =
        b"POST / HTTP/1.1\r\nhost:x\r\nTransfer-Encoding: chunked\r\n\r\n03;x\r\nabc\r\n0\r\n\r\n";
    let mut stream = proxy.tunnel("localhost", server.port()).await;
    stream.write_all(request).await.unwrap();
    proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    proxy.engine.holds().release(1, Release::Go);
    proxy
        .until(1, |row| row.state == State::Held(Side::Answer))
        .await;
    proxy.engine.holds().release_all();
    assert_eq!(read_until(&mut stream, b"hello").await, ANSWER);
    assert_eq!(server.seen()[0], request);
}

#[tokio::test]
async fn a_held_request_ends_with_its_client() {
    let proxy = Proxy::start(&[]).await;
    proxy.rules(vec![(
        "*",
        Action::Hold {
            side: Side::Request,
        },
    )]);
    let mut stream = proxy.connect().await;
    stream
        .write_all(b"GET http://a.test/ HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    proxy
        .until(1, |row| row.state == State::Held(Side::Request))
        .await;
    drop(stream);
    assert_eq!(proxy.failure(1).await, "the program ended the connection");
    assert!(!proxy.engine.holds().release(1, Release::Go));
}

#[tokio::test]
async fn sends_a_request_again() {
    let server = Server::start(true, b"body", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[&server]).await;
    let repeat = Repeat {
        method: "POST".into(),
        url: format!("https://localhost:{}/x", server.port()),
        headers: vec![("X-One".into(), "1".into())],
        body: b"body".to_vec(),
        http2: true,
    };
    let id = proxy.engine.repeat(repeat).await.unwrap();
    let row = proxy.finished(id).await;
    assert_eq!(
        (row.source, row.status, row.state.clone()),
        (Source::Repeat, 200, State::Done)
    );
    let expected = format!(
        "POST /x HTTP/1.1\r\nHost: localhost:{}\r\nX-One: 1\r\nContent-Length: 4\r\n\r\nbody",
        server.port()
    );
    assert_eq!(String::from_utf8_lossy(&server.seen()[0]), expected);
}
