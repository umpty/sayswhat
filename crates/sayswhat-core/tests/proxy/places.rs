use sayswhat_core::proxy::Scope;
use sayswhat_core::traffic::Limits;

use tokio::io::AsyncWriteExt;

use crate::support::{After, Proxy, Server, read_until, talk};

#[tokio::test]
async fn serves_its_certificate_and_nothing_else() {
    let proxy = Proxy::start(&[]).await;
    let own = proxy.engine.address();
    let get = async |path: &str| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: {own}\r\n\r\n");
        String::from_utf8_lossy(&talk(proxy.connect().await, request.as_bytes()).await).into_owned()
    };
    assert!(get("/").await.contains("Certificate"));
    assert!(get(&format!("http://{own}")).await.contains("Certificate"));
    assert!(
        get("/sayswhat.pem")
            .await
            .ends_with(&proxy.engine.authority().pem())
    );
    assert!(
        get("/sayswhat.cer")
            .await
            .contains("application/x-x509-ca-cert")
    );
    assert!(
        get("/proxy.pac")
            .await
            .contains(&format!("return \"PROXY {own}; DIRECT\";"))
    );
    for path in [
        "/authority.pem",
        "/../authority.pem",
        "/api",
        "/sayswhat.key",
    ] {
        assert!(get(path).await.starts_with("HTTP/1.1 404"), "{path}");
    }
    for path in ["/", "/sayswhat.pem", "/sayswhat.cer", "/proxy.pac"] {
        assert!(!get(path).await.contains("PRIVATE"), "{path}");
    }
    assert!(proxy.list().is_empty());
}

#[tokio::test]
async fn a_host_that_is_skipped_keeps_its_own_certificate() {
    let server = Server::start(
        true,
        b"\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        After::Close,
    )
    .await;
    let scope = Scope {
        only: Vec::new(),
        skip: vec!["local*".into()],
    };
    let proxy = Proxy::with(Vec::new(), Limits::default(), scope).await;
    let tunnel = proxy.tunnel("localhost", server.port()).await;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(server.identity.as_ref().unwrap().certificate.clone())
        .unwrap();
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    // Reaching the point where the certificate of the server itself is judged is enough here.
    let result = connector
        .connect("localhost".try_into().unwrap(), tunnel)
        .await;
    if let Ok(stream) = result {
        assert!(
            talk(stream, b"GET / HTTP/1.1\r\n\r\n")
                .await
                .starts_with(b"HTTP/1.1 204")
        );
    }
    let row = proxy.finished(1).await;
    assert_eq!((&*row.method, &*row.path), ("CONNECT", ""));
    assert!(row.answer.body.length > 0);
}

#[tokio::test]
async fn a_server_that_speaks_first_is_heard() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            _ = socket.write_all(b"220 hello\r\n").await;
            _ = socket.shutdown().await;
        }
    });
    let proxy = Proxy::start(&[]).await;
    let mut stream = proxy.tunnel("localhost", port).await;
    assert_eq!(read_until(&mut stream, b"\r\n").await, b"220 hello\r\n");
    drop(stream);
    assert_eq!(proxy.finished(1).await.answer.body.length, 11);
}

#[tokio::test]
async fn a_program_that_does_not_like_the_certificate_is_named() {
    let server = Server::start(true, b"\r\n\r\n", b"", After::Close).await;
    let proxy = Proxy::start(&[&server]).await;
    // One that looks after the greeting, as some libraries do, and says nothing.
    drop(proxy.secure(server.port(), &[b"http/1.1"]).await);
    assert!(
        proxy
            .failure(1)
            .await
            .contains("when it saw the certificate")
    );
    // One that has its own list, and says so.
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let tunnel = proxy.tunnel("localhost", server.port()).await;
    assert!(
        connector
            .connect("localhost".try_into().unwrap(), tunnel)
            .await
            .is_err()
    );
    assert_eq!(
        proxy.failure(2).await,
        "the program does not trust the certificate of sayswhat"
    );
    // One that greets with something else.
    let garbage = talk(
        proxy.tunnel("localhost", server.port()).await,
        b"\x16nonsense that is no greeting",
    )
    .await;
    assert!(garbage.len() < 20);
    assert!(proxy.failure(3).await.contains("did not greet"));
}

#[cfg(target_os = "linux")]
mod network {
    use std::net::{IpAddr, SocketAddr, UdpSocket};

    use tokio::net::TcpStream;

    use super::*;

    /// The address of this machine in its network. Asking for the route sends nothing.
    fn address() -> IpAddr {
        let socket = UdpSocket::bind("0.0.0.0:0").expect("a test that works");
        socket.connect("192.0.2.1:9").expect("a test that works");
        socket.local_addr().expect("a test that works").ip()
    }

    #[tokio::test]
    async fn devices_that_are_not_allowed_cannot_keep_it_busy() {
        use tokio::io::AsyncReadExt;
        let proxy = Proxy::start(&[]).await;
        let network = proxy.engine.join_network(address()).await.unwrap();
        let mut silent = Vec::new();
        for _ in 0..16 {
            silent.push(TcpStream::connect(network).await.unwrap());
        }
        let ends = |mut stream: TcpStream, seconds: u64| async move {
            let read = async move { stream.read(&mut [0; 16]).await.unwrap_or(0) };
            let time = std::time::Duration::from_secs(seconds);
            tokio::time::timeout(time, read).await == Ok(0)
        };
        assert!(ends(TcpStream::connect(network).await.unwrap(), 2).await);
        let last = silent.pop().unwrap();
        assert!(!ends(silent.pop().unwrap(), 1).await);
        assert!(ends(last, 10).await);
    }

    #[tokio::test]
    async fn a_device_waits_until_it_is_allowed() {
        let server = Server::start(
            false,
            b"\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            After::Close,
        )
        .await;
        let proxy = Proxy::start(&[]).await;
        let own = address();
        assert!(
            TcpStream::connect(SocketAddr::new(own, proxy.engine.address().port()))
                .await
                .is_err()
        );
        for wrong in ["0.0.0.0", "::", "127.0.0.1", "224.0.0.1"] {
            let joined = proxy.engine.join_network(wrong.parse().unwrap()).await;
            assert!(
                joined.is_err() && proxy.engine.network().is_none(),
                "{wrong}"
            );
        }
        let network = proxy.engine.join_network(own).await.unwrap();
        let connect = async || TcpStream::connect(network).await.unwrap();
        let request = format!("GET http://localhost:{}/ HTTP/1.1\r\n\r\n", server.port());
        assert!(
            talk(connect().await, request.as_bytes())
                .await
                .starts_with(b"HTTP/1.1 403")
        );
        assert!(
            talk(connect().await, b"CONNECT a.test:443 HTTP/1.1\r\n\r\n")
                .await
                .starts_with(b"HTTP/1.1 403")
        );
        assert!(
            talk(connect().await, b"GET /sayswhat.pem HTTP/1.1\r\n\r\n")
                .await
                .starts_with(b"HTTP/1.1 200")
        );
        let devices = proxy.engine.devices();
        assert_eq!(
            (devices.len(), devices[0].address, devices[0].allowed),
            (1, own, false)
        );
        proxy.engine.allow(own, true);
        let got = String::from_utf8(talk(connect().await, request.as_bytes()).await).unwrap();
        assert!(got.contains("is on this machine"), "{got}");
        assert_eq!(server.seen(), [] as [Vec<u8>; 0]);
        proxy.engine.leave_network();
        assert_eq!(
            proxy.engine.devices(),
            [] as [sayswhat_core::proxy::Device; 0]
        );
        for _ in 0..100 {
            if TcpStream::connect(network).await.is_err() {
                return;
            }
        }
        panic!("still listening on the network");
    }
}
