//! Reading and passing on bytes.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::body::Body;
use crate::head::{Head, HeadError};
use crate::upstream::Stream;

const READ: usize = 32 * 1024;
const TICK: Duration = Duration::from_millis(50);

#[derive(Debug, thiserror::Error)]
pub(super) enum Broken {
    #[error("{0}")]
    Read(io::Error),
    #[error("{0}")]
    Write(io::Error),
    #[error("{0}")]
    Head(#[from] HeadError),
    #[error("the connection ended in the middle of the body")]
    Cut,
    #[error("the connection ended in the middle of the head")]
    CutHead,
}

/// A connection with what was read from it and not used yet.
pub(super) struct Wire {
    pub(super) stream: Box<dyn Stream>,
    pub(super) buffer: BytesMut,
}

impl Wire {
    pub(super) fn new(stream: Box<dyn Stream>) -> Self {
        Self {
            stream,
            buffer: BytesMut::with_capacity(READ),
        }
    }

    pub(super) async fn fill(&mut self) -> io::Result<usize> {
        fill(&mut self.stream, &mut self.buffer).await
    }

    /// Ends the connection so that the other side knows nothing is missing.
    pub(super) async fn close(mut self) {
        _ = tokio::time::timeout(Duration::from_secs(5), self.stream.shutdown()).await;
    }
}

/// Reads once. Nothing is lost when this is stopped halfway.
pub(super) async fn fill(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
) -> io::Result<usize> {
    buffer.reserve(READ);
    match reader.read_buf(buffer).await {
        // A server that ends without saying goodbye in TLS is common, and `Body` knows if it matters.
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
        other => other,
    }
}

/// Reads a head, or nothing when the connection ended before it.
pub(super) async fn read_head(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
) -> Result<Option<Head>, Broken> {
    loop {
        if let Some(head) = Head::take(buffer)? {
            return Ok(Some(head));
        }
        if fill(reader, buffer).await.map_err(Broken::Read)? == 0 {
            return if buffer.is_empty() {
                Ok(None)
            } else {
                Err(Broken::CutHead)
            };
        }
    }
}

/// Writes at most this many bytes per second, or without a limit for 0.
pub(super) async fn write(
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
    rate: u64,
) -> Result<(), Broken> {
    if rate == 0 {
        return writer.write_all(bytes).await.map_err(Broken::Write);
    }
    let step = usize::try_from(rate / 20).unwrap_or(usize::MAX).max(1);
    let pause = if rate < 20 {
        Duration::from_secs(1) / u32::try_from(rate).unwrap_or(1)
    } else {
        TICK
    };
    for part in bytes.chunks(step) {
        writer.write_all(part).await.map_err(Broken::Write)?;
        writer.flush().await.map_err(Broken::Write)?;
        tokio::time::sleep(pause).await;
    }
    Ok(())
}

/// Passes a body on, byte for byte, and gives its content to `content`.
pub(super) async fn pass(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    body: &mut Body,
    writer: &mut (impl AsyncWrite + Unpin),
    rate: u64,
    mut content: impl FnMut(&[u8]),
) -> Result<(), Broken> {
    loop {
        if !buffer.is_empty() {
            let used = body.feed(buffer, &mut content)?;
            write(writer, &buffer[..used], rate).await?;
            buffer.advance(used);
        }
        if body.is_done() {
            break;
        }
        writer.flush().await.map_err(Broken::Write)?;
        if fill(reader, buffer).await.map_err(Broken::Read)? == 0 {
            if body.may_end() {
                break;
            }
            return Err(Broken::Cut);
        }
    }
    writer.flush().await.map_err(Broken::Write)
}

/// A body that was read before it goes on.
#[derive(Debug, Default)]
pub(super) struct Collected {
    /// As it came, with chunks.
    pub(super) raw: Vec<u8>,
    pub(super) content: Vec<u8>,
    pub(super) whole: bool,
}

/// Reads a body up to a limit. What is over it stays unread.
pub(super) async fn collect(
    reader: &mut (impl AsyncRead + Unpin),
    buffer: &mut BytesMut,
    body: &mut Body,
    limit: usize,
    mut content: impl FnMut(&[u8]),
) -> Result<Collected, Broken> {
    let mut collected = Collected::default();
    loop {
        let used = body.feed(buffer, |part| {
            content(part);
            collected.content.extend_from_slice(part);
        })?;
        collected.raw.extend_from_slice(&buffer[..used]);
        buffer.advance(used);
        if body.is_done() || collected.raw.len() >= limit {
            collected.whole = body.is_done();
            return Ok(collected);
        }
        if fill(reader, buffer).await.map_err(Broken::Read)? == 0 {
            if body.may_end() {
                collected.whole = true;
                return Ok(collected);
            }
            return Err(Broken::Cut);
        }
    }
}

/// A stream of which the first bytes were read already.
pub(super) struct Prefixed {
    pub(super) first: BytesMut,
    pub(super) stream: Box<dyn Stream>,
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.first.is_empty() {
            return Pin::new(&mut self.stream).poll_read(context, out);
        }
        let some = out.remaining().min(self.first.len());
        out.put_slice(&self.first[..some]);
        self.first.advance(some);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
