//! The HTTP/1.1 upgrade handshake with an upstream (WebSocket, `101
//! Switching Protocols`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use wafi_http_types::{Method, Request, Response, StatusCode, Uri};

use super::body::ResponseBody;
use super::conn::{PoolKey, UpstreamConn, UpstreamStream};
use super::{
    ClientConfig, Error, Origin, ParsedUpstreamResponse, finish_response, write_request_head,
};
use crate::headers::ParsedHeaders;
use crate::proto::h1::{HeadReader, ParseStatus};

/// An upgraded raw bidirectional stream that preserves any bytes already read
/// from the socket after the `101 Switching Protocols` response headers.
pub struct UpgradedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> UpgradedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UpgradedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.pos += take;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UpgradedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Outcome of an upstream HTTP/1.1 upgrade handshake (e.g. WebSocket).
pub enum UpgradeOutcome {
    /// Upstream accepted with `101 Switching Protocols`.
    Upgraded {
        headers: wafi_http_types::HeaderMap,
        stream: UpgradedStream<UpstreamStream>,
    },
    /// Upstream refused the upgrade with a non-101 HTTP response.
    Rejected(Response<ResponseBody>),
}

/// Perform an inline HTTP/1.1 upgrade handshake (e.g. WebSocket) on a fresh
/// connection to `origin`, with zero `hyper` involvement and zero spawned tasks.
pub async fn upgrade(
    client: &ClientConfig,
    origin: &Origin,
    target: &str,
    headers: &wafi_http_types::HeaderMap,
) -> Result<UpgradeOutcome, Error> {
    let mut conn = UpstreamConn::connect(client, origin).await?;
    let uri: Uri = target
        .parse()
        .map_err(|e: wafi_http_types::uri::InvalidUri| {
            Error::Failed(io::Error::new(io::ErrorKind::InvalidInput, e).into())
        })?;
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(()).map_err(|e| Error::Failed(e.into()))?;
    let (parts, _) = req.into_parts();

    conn.write_buf.ensure();
    conn.write_buf.clear();
    write_request_head(&mut conn.write_buf, origin, &parts, Some(0)).map_err(Error::Failed)?;
    conn.io
        .write_all(&conn.write_buf)
        .await
        .map_err(|e| Error::Failed(e.into()))?;

    let mut parsed_headers = ParsedHeaders::with_capacity(24);
    let mut reader = HeadReader::default();
    loop {
        if !conn.read_buf.is_empty() {
            match reader.response(
                conn.read_buf.filled(),
                false,
                &mut parsed_headers,
                client.limits,
            ) {
                Ok(ParseStatus::Complete(head)) => {
                    if (100..200).contains(&head.status) && head.status != 101 {
                        conn.read_buf.consume(head.head_len);
                        continue;
                    }
                    let status =
                        StatusCode::from_u16(head.status).map_err(|e| Error::Failed(e.into()))?;
                    let header_map = parsed_headers
                        .to_header_map(conn.read_buf.filled())
                        .map_err(|e| Error::Failed(e.into()))?;
                    conn.read_buf.consume(head.head_len);

                    if status == StatusCode::SWITCHING_PROTOCOLS {
                        if header_map.contains_key(wafi_http_types::header::CONTENT_LENGTH)
                            || header_map.contains_key(wafi_http_types::header::TRANSFER_ENCODING)
                        {
                            return Err(Error::Failed(
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "upstream 101 response carried forbidden framing header",
                                )
                                .into(),
                            ));
                        }
                        let leftover = conn.read_buf.take_remaining();
                        let UpstreamConn { io, .. } = conn;
                        return Ok(UpgradeOutcome::Upgraded {
                            headers: header_map,
                            stream: UpgradedStream::new(io, leftover),
                        });
                    }
                    let pool_key = PoolKey::new(client.id, origin);
                    return Ok(UpgradeOutcome::Rejected(finish_response(
                        conn,
                        pool_key,
                        client.pool,
                        ParsedUpstreamResponse {
                            status,
                            headers: header_map,
                            framing: head.framing,
                            keep_alive: false,
                        },
                    )));
                }
                Ok(ParseStatus::Incomplete) => {}
                Err(e) => return Err(Error::Failed(e.into())),
            }
        }
        let n = conn
            .read_buf
            .read_more(&mut conn.io, 4096)
            .await
            .map_err(|e| Error::Failed(e.into()))?;
        if n == 0 {
            return Err(Error::Failed(
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed before upgrade response",
                )
                .into(),
            ));
        }
    }
}
