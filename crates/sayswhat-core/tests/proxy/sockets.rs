use sayswhat_core::traffic::{FrameKind, Kind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::support::{After, Proxy, Server, read_until};

const GREETING: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n\x81\x05hello";

#[tokio::test]
async fn follows_the_messages_of_a_websocket() {
    let server = Server::start(true, b"\r\n\r\n", GREETING, After::Stay).await;
    let proxy = Proxy::start(&[&server]).await;
    let mut stream = proxy.secure(server.port(), &[b"http/1.1"]).await;
    let request = b"GET /chat HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\n\r\n";
    stream.write_all(request).await.unwrap();
    assert_eq!(read_until(&mut stream, b"hello").await, GREETING);
    let masked = b"\x81\x84\x01\x02\x03\x04\x76\x6d\x71\x60\x88\x80\x00\x00\x00\x00";
    stream.write_all(masked).await.unwrap();
    let row = proxy.until(1, |row| row.frames.len() == 3).await;
    assert_eq!(row.kind, Kind::WebSocket);
    let frames: Vec<_> = row
        .frames
        .iter()
        .map(|frame| (frame.from_client, frame.kind, proxy.body(&frame.body)))
        .collect();
    assert_eq!(frames[0], (false, FrameKind::Text, b"hello".to_vec()));
    assert_eq!(frames[1], (true, FrameKind::Text, b"word".to_vec()));
    assert_eq!(frames[2], (true, FrameKind::Close, Vec::new()));
    // Only so many messages are kept, and the rest is counted.
    let many = b"\x81\x80\x00\x00\x00\x00".repeat(10_005);
    stream.write_all(&many).await.unwrap();
    let row = proxy.until(1, |row| row.frames_dropped == 8).await;
    assert_eq!(row.frames.len(), 10_000);
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    _ = stream.read_to_end(&mut rest).await;
    assert!(!proxy.finished(1).await.is_open());
}
