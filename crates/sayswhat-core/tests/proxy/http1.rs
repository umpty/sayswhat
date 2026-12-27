use sayswhat_core::proxy::Scope;
use sayswhat_core::traffic::{Kind, Limits, State, Version};
use tokio::io::AsyncWriteExt;

use crate::support::{After, Proxy, Server, read_until, talk};

const REQUEST: &[u8] = b"POST /a?b=%7e HTTP/1.1\r\nHost: localhost\r\nX-MiXed:1\r\nx-dup: a\r\nAccept:   two  \r\nX-Dup: b\r\nX-Fold: a\r\n b\r\nTransfer-Encoding: chunked\r\n\r\n3;e=1\r\nabc\r\n02\r\nde\r\n0\r\nX-T: 1\r\n\r\n";
const ANSWER: &[u8] = b"HTTP/1.1 200 Fine by me\r\nx-LOWER: 1\r\nSet-Cookie: a=1\r\nX-Odd:   spaced \r\nset-cookie: b=2\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nX-Trailer: t\r\n\r\n";
const SMALL: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

#[tokio::test]
async fn passes_every_byte_through_encryption() {
    let server = Server::start(true, b"1\r\n\r\n", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[&server]).await;
    let stream = proxy.secure(server.port(), &[b"h2", b"http/1.1"]).await;
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let got = talk(stream, REQUEST).await;
    assert_eq!(
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(ANSWER)
    );
    assert_eq!(server.seen(), [REQUEST]);

    let row = proxy.finished(1).await;
    assert_eq!(
        (row.state.clone(), row.status, row.version),
        (State::Done, 200, Version::Http11)
    );
    assert_eq!(
        row.url(),
        format!("https://localhost:{}/a?b=%7e", server.port())
    );
    assert_eq!(proxy.body(&row.request.body), b"abcde");
    assert_eq!(proxy.body(&row.answer.body), b"abcde");
    assert_eq!(
        proxy.body(row.answer.trailers.as_ref().unwrap()),
        b"X-Trailer: t\r\n"
    );
    assert!(ANSWER.starts_with(&proxy.body(&row.answer.head)));
    let tls = row.tls.unwrap();
    assert_eq!(tls.version, "TLS 1.3");
    assert!(row.times.secure.is_some() && row.times.answered.is_some() && row.times.done.is_some());
    assert!(row.changed.is_empty() && row.request.original.is_none());
}

#[tokio::test]
async fn passes_a_plain_request_without_the_words_for_the_proxy() {
    let server = Server::start(false, b"\r\n\r\n", ANSWER, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let port = server.port();
    let request = format!(
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\nHOST:127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic eDp5\r\na:  b\r\n\r\n"
    );
    assert_eq!(
        talk(proxy.connect().await, request.as_bytes()).await,
        ANSWER
    );
    let expected = format!("GET /x HTTP/1.1\r\nHOST:127.0.0.1:{port}\r\na:  b\r\n\r\n");
    assert_eq!(String::from_utf8_lossy(&server.seen()[0]), expected);
}

#[tokio::test]
async fn keeps_a_connection_for_the_next_request() {
    let server = Server::start(true, b"\r\n\r\n", SMALL, After::Stay).await;
    let proxy = Proxy::start(&[&server]).await;
    let mut stream = proxy.secure(server.port(), &[]).await;
    for path in ["/1", "/2", "/3"] {
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_until(&mut stream, b"ok").await, SMALL);
    }
    let rows = proxy.list();
    assert_eq!(rows.len(), 3);
    assert!(rows[0].times.connect.is_some());
    assert!(rows[1].times.connect.is_none());
}

#[tokio::test]
async fn an_answer_that_is_cut_off_arrives_cut_off() {
    let cut = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
    let server = Server::start(false, b"\r\n\r\n", cut, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let got = talk(
        proxy.tunnel("localhost", server.port()).await,
        b"GET / HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(got, cut);
    assert!(proxy.failure(1).await.contains("in the middle of the body"));
}

#[tokio::test]
async fn an_answer_without_a_length_ends_with_the_connection() {
    let open = b"HTTP/1.0 200 OK\r\n\r\nall of it";
    let server = Server::start(true, b"\r\n\r\n", open, After::Close).await;
    let proxy = Proxy::start(&[&server]).await;
    let got = talk(
        proxy.secure(server.port(), &[]).await,
        b"GET / HTTP/1.1\r\n\r\n",
    )
    .await;
    assert_eq!(got, open);
    assert_eq!(proxy.finished(1).await.state, State::Done);
}

#[tokio::test]
async fn passes_early_words_of_the_server() {
    let answer = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
    let server = Server::start(false, b"\r\n\r\n", answer, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let got = talk(
        proxy.tunnel("localhost", server.port()).await,
        b"GET / HTTP/1.1\r\nExpect: 100-continue\r\n\r\n",
    )
    .await;
    assert_eq!(got, answer);
    assert_eq!(proxy.finished(1).await.status, 204);
}

#[tokio::test]
async fn a_server_that_answers_before_the_request_ends_is_heard() {
    let early = b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let server = Server::start(false, b"\r\n\r\n", early, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let mut stream = proxy.tunnel("localhost", server.port()).await;
    stream
        .write_all(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_until(&mut stream, b"\r\n\r\n").await, early);
    drop(stream);
    assert_eq!(proxy.finished(1).await.status, 413);
}

#[tokio::test]
async fn names_what_went_wrong_with_the_server() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let silent = Server::start(false, b"\r\n\r\n", b"", After::Close).await;
    let noise = Server::start(false, b"\r\n\r\n", b"SSH-2.0-x\r\n\r\n", After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let get = |port| format!("GET http://localhost:{port}/ HTTP/1.1\r\n\r\n").into_bytes();

    let got = talk(proxy.connect().await, &get(closed)).await;
    assert!(got.starts_with(b"HTTP/1.1 502 Bad Gateway\r\n"));
    assert!(String::from_utf8_lossy(&got).contains("sayswhat: could not connect to localhost"));
    assert!(proxy.failure(1).await.starts_with("could not connect"));

    assert_eq!(talk(proxy.connect().await, &get(silent.port())).await, b"");
    assert_eq!(
        proxy.failure(2).await,
        "the server ended the connection without an answer"
    );

    let got = talk(proxy.connect().await, &get(noise.port())).await;
    assert!(got.starts_with(b"HTTP/1.1 502"));
    assert!(
        proxy
            .failure(3)
            .await
            .contains("does not answer as HTTP does")
    );

    let own = proxy.engine.address().port();
    let got = talk(proxy.connect().await, &get(own)).await;
    assert!(String::from_utf8_lossy(&got).contains("is this proxy itself"));
}

#[tokio::test]
async fn a_server_that_nobody_trusts_is_not_trusted() {
    let server = Server::start(true, b"\r\n\r\n", SMALL, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let stream = proxy.secure(server.port(), &[b"http/1.1"]).await;
    let got =
        String::from_utf8(talk(stream, b"GET / HTTP/1.1\r\nCookie: secret\r\n\r\n").await).unwrap();
    assert!(
        got.starts_with("HTTP/1.1 502") && got.contains("the certificate of localhost"),
        "{got}"
    );
    assert!(
        proxy
            .failure(1)
            .await
            .contains("the certificate of localhost")
    );
    assert_eq!(server.seen(), [] as [Vec<u8>; 0]);
}

#[tokio::test]
async fn refuses_what_cannot_be_followed() {
    let server = Server::start(false, b"\r\n\r\n", SMALL, After::Close).await;
    let proxy = Proxy::start(&[]).await;
    for request in [
        &b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"GET / HTTP/1.1\r\nBad Header: x\r\n\r\n",
        b"GET / HTTP/3\r\n\r\n",
    ] {
        let got = talk(proxy.tunnel("localhost", server.port()).await, request).await;
        assert!(
            got.starts_with(b"HTTP/1.1 400") || got.is_empty(),
            "{request:?}"
        );
    }
    let got = talk(proxy.connect().await, b"CONNECT :443 HTTP/1.1\r\n\r\n").await;
    assert!(got.starts_with(b"HTTP/1.1 400"));
    assert_eq!(server.seen(), [] as [Vec<u8>; 0]);
}

#[tokio::test]
async fn keeps_a_part_of_a_large_body_and_passes_all_of_it() {
    let server = Server::start(false, b"\r\n\r\n", SMALL, After::Close).await;
    let limits = Limits {
        body: 1000,
        ..Limits::default()
    };
    let proxy = Proxy::with(Vec::new(), limits, Scope::default()).await;
    let mut request = b"POST / HTTP/1.1\r\nContent-Length: 3000000\r\n\r\n".to_vec();
    request.resize(request.len() + 2_999_996, b'x');
    request.extend_from_slice(b"\r\n\r\n");
    assert_eq!(
        talk(proxy.tunnel("localhost", server.port()).await, &request).await,
        SMALL
    );
    let row = proxy.finished(1).await;
    assert_eq!(
        (row.request.body.length, row.request.body.kept),
        (3_000_000, 1000)
    );
    assert_eq!(server.seen()[0], request);
}

#[tokio::test]
async fn other_traffic_goes_by_untouched() {
    let server = Server::start(false, b"\n", b"\x00\x01reply", After::Close).await;
    let proxy = Proxy::start(&[]).await;
    let got = talk(
        proxy.tunnel("localhost", server.port()).await,
        b"\x02binary\n",
    )
    .await;
    assert_eq!(got, b"\x00\x01reply");
    let row = proxy.finished(1).await;
    assert_eq!(
        (row.kind, row.request.body.length, row.answer.body.length),
        (Kind::Tunnel, 8, 7)
    );
}
