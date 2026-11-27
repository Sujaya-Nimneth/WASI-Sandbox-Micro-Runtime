use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::p2::{OutputStream, Pollable, StreamError, StreamResult};

use crate::report::StreamChunk;

#[derive(Debug, Clone, Copy)]
pub enum StdioKind {
    Stdout,
    Stderr,
}

#[derive(Debug)]
struct CaptureBuffer {
    buf: Vec<u8>,
    max_bytes: usize,
    truncated: bool,
    kind: StdioKind,
    stream_tx: Option<mpsc::UnboundedSender<StreamChunk>>,
}

impl CaptureBuffer {
    fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let remaining = self.max_bytes.saturating_sub(self.buf.len());
        if remaining == 0 {
            self.truncated = true;
            return;
        }
        let take = bytes.len().min(remaining);
        if take < bytes.len() {
            self.truncated = true;
        }
        let slice = &bytes[..take];
        self.buf.extend_from_slice(slice);

        if let Some(tx) = &self.stream_tx {
            let text = String::from_utf8_lossy(slice).into_owned();
            let chunk = match self.kind {
                StdioKind::Stdout => StreamChunk::Stdout(text),
                StdioKind::Stderr => StreamChunk::Stderr(text),
            };
            let _ = tx.send(chunk);
        }
    }
}

/// Bounded in-memory `stdout`/`stderr` capture stream shared across WASI 0.2 and 0.3 guests.
#[derive(Debug, Clone)]
pub struct BoundedCapturePipe {
    inner: Arc<Mutex<CaptureBuffer>>,
}

impl BoundedCapturePipe {
    /// Creates a new capture pipe capped at `max_bytes` with optional live chunk streaming.
    #[must_use]
    pub fn new(
        kind: StdioKind,
        max_bytes: usize,
        stream_tx: Option<mpsc::UnboundedSender<StreamChunk>>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CaptureBuffer {
                buf: Vec::new(),
                max_bytes,
                truncated: false,
                kind,
                stream_tx,
            })),
        }
    }

    /// Extracts captured UTF-8 text and whether the stream hit its byte ceiling.
    #[must_use]
    pub fn snapshot(&self) -> (String, bool) {
        let guard = self.inner.lock();
        (
            String::from_utf8_lossy(&guard.buf).into_owned(),
            guard.truncated,
        )
    }
}

impl IsTerminal for BoundedCapturePipe {
    fn is_terminal(&self) -> bool {
        false
    }
}

impl StdoutStream for BoundedCapturePipe {
    fn p2_stream(&self) -> Box<dyn OutputStream> {
        Box::new(self.clone())
    }

    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
        Box::new(self.clone())
    }
}

#[async_trait::async_trait]
impl Pollable for BoundedCapturePipe {
    async fn ready(&mut self) {}
}

impl OutputStream for BoundedCapturePipe {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        self.inner.lock().push(&bytes);
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(64 * 1024)
    }
}

impl AsyncWrite for BoundedCapturePipe {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.lock().push(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Ensures error code import stays cleanly decoupled if unused.
#[allow(dead_code)]
fn _unused_stream_error_marker(_: StreamError) {}
