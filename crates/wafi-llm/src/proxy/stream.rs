//! How a streamed answer reaches the client: read from the backend in the
//! connection's own task, or, when Content Safety checks it, copied by a task
//! of its own.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::timeout;
use wafi_common::future::StreamExt;
use wafi_common::json;
use wafi_http::Body;

use super::{Finalizer, audit_llm, note_security};
use crate::Llm;
use crate::sse::{SseProcessor, Usage};
use crate::upstream::Upstream;

/// The stream copied by a task of its own, through a channel: for Content
/// Safety, whose checks of the output wait on a service ([`deliver`]).
#[allow(clippy::too_many_arguments)]
pub(super) fn stream_in_task(
    llm: &Arc<Llm>,
    fin: Finalizer,
    upstream: Upstream,
    mut chunks: wafi_http::client::BytesStream,
    first: Bytes,
    filter: Option<crate::guard::StreamFilter>,
    client_wants_usage: bool,
    idle: std::time::Duration,
    deadline: tokio::time::Instant,
) -> Body {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let task_llm = llm.clone();
    tokio::spawn(async move {
        // Holds the node's in-flight slot until the stream ends.
        let _upstream = upstream;
        let mut fin = fin;
        let mut sse = SseProcessor::new(client_wants_usage);
        sse.filter = filter;
        let imds = &task_llm.app.imds;
        // Output waiting for Content Safety (when it checks streams).
        let mut held = bytes::BytesMut::new();
        let out = sse.push(&first);
        let mut client_gone = !deliver(&mut sse, &mut held, out, false, &tx, imds).await;
        let deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline);
        while !client_gone {
            if sse.stopped() {
                // Output protection withheld the rest; end the stream (and
                // the generation, by dropping the backend connection).
                let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
                fin.record.outcome = "content_filter".into();
                break;
            }
            tokio::select! {
                _ = tx.closed() => { client_gone = true; }
                _ = &mut deadline => { fin.record.outcome = "timeout".into(); break; }
                next = timeout(idle, chunks.next()) => match next {
                    Err(_) => { fin.record.outcome = "timeout".into(); break; }
                    Ok(None) => {
                        let rest = sse.finish();
                        deliver(&mut sse, &mut held, rest, true, &tx, imds).await;
                        fin.record.outcome = if sse.stopped() {
                            let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
                            "content_filter"
                        } else {
                            "completed"
                        }
                        .into();
                        break;
                    }
                    Ok(Some(Err(_))) => { fin.record.outcome = "upstream_error".into(); break; }
                    Ok(Some(Ok(bytes))) => {
                        let out = sse.push(&bytes);
                        client_gone = !deliver(&mut sse, &mut held, out, false, &tx, imds).await;
                    }
                },
            }
        }
        if let Some(report) = sse
            .filter
            .as_ref()
            .map(|f| &f.report)
            .filter(|r| !r.is_empty())
        {
            let action = if sse.stopped() {
                "block"
            } else {
                report.action()
            };
            audit_llm(
                &task_llm.app,
                &fin.record,
                "llm_output",
                action,
                &report.summary(),
            );
            note_security(&mut fin.record, format!("output:{}", report.summary()));
        }
        if matches!(fin.record.outcome.as_str(), "timeout" | "upstream_error") {
            // Tell the client why the stream ended early.
            let event = format!(
                "data: {}\n\n",
                json!({"error": {"message": "the model backend stopped responding", "type": "server_error", "code": fin.record.outcome}})
            );
            let _ = tx.send(Ok(Bytes::from(event))).await;
        }
        fin.usage = sse.usage.or_else(|| {
            Some(Usage {
                prompt_tokens: fin.est_prompt_tokens,
                completion_tokens: sse.estimated_completion_tokens(),
            })
        });
        // Dropping `chunks` here closes the backend connection, which makes
        // vLLM abort the generation when the client disconnected.
    });
    Body::from_channel(rx)
}

/// Most output gathered for one write to the client.
const STREAM_WRITE_MAX: usize = 64 * 1024;

/// A streamed completion's body, read from the backend as the client takes
/// it, in the connection's own task: no task and channel between them, and
/// every event that has arrived by then goes out in one write. With a
/// coalescing window (`stream_coalesce_ms`), the backend is not read again
/// until the window after a write has passed, so the events of a fast
/// stream go out several to a read, TLS record and write; the first event,
/// and one after a spell longer than the window, go at once, and none waits
/// longer than the window. The output filter (without Content Safety) runs
/// on the way. When the stream ends, fails, times out, or the client goes
/// away (the body is dropped), the request is finalized as the copying task
/// did.
pub(super) struct LlmStream {
    chunks: wafi_http::client::BytesStream,
    sse: SseProcessor,
    fin: Option<Finalizer>,
    llm: Arc<Llm>,
    /// Holds the node's in-flight slot until the stream ends; dropped then,
    /// with `chunks`, which closes the backend connection.
    upstream: Option<Upstream>,
    idle: std::time::Duration,
    /// When the backend last sent something; the idle timer is set from it
    /// only when it fires, not reset for every token.
    last_data: tokio::time::Instant,
    idle_timer: std::pin::Pin<Box<tokio::time::Sleep>>,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    /// Output not yet handed to the client.
    out: bytes::BytesMut,
    /// Output to hand over before `out`: a chunk forwarded without a copy.
    whole: Option<Bytes>,
    done: bool,
    /// The coalescing window (zero: none).
    coalesce: std::time::Duration,
    /// When output was last handed to the client.
    last_write: Option<tokio::time::Instant>,
    /// Wakes the stream at the end of a coalescing window (made on first use).
    hold: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl LlmStream {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        llm: Arc<Llm>,
        fin: Finalizer,
        upstream: Upstream,
        chunks: wafi_http::client::BytesStream,
        first: Bytes,
        filter: Option<crate::guard::StreamFilter>,
        client_wants_usage: bool,
        idle: std::time::Duration,
        deadline: tokio::time::Instant,
    ) -> Self {
        let mut sse = SseProcessor::new(client_wants_usage);
        sse.filter = filter;
        let now = tokio::time::Instant::now();
        let coalesce = std::time::Duration::from_millis(llm.config.stream_coalesce_ms);
        let mut stream = Self {
            chunks,
            sse,
            fin: Some(fin),
            llm,
            upstream: Some(upstream),
            idle,
            last_data: now,
            idle_timer: Box::pin(tokio::time::sleep_until(now + idle)),
            deadline: Box::pin(tokio::time::sleep_until(deadline)),
            out: bytes::BytesMut::new(),
            whole: None,
            done: false,
            coalesce,
            last_write: None,
            hold: None,
        };
        stream.take(first);
        stream
    }

    /// Run a chunk from the backend through the processor.
    fn take(&mut self, chunk: Bytes) {
        self.last_data = tokio::time::Instant::now();
        if let Some(out) = self.sse.push_bytes(chunk) {
            if self.whole.is_none() && self.out.is_empty() {
                self.whole = Some(out);
            } else {
                if let Some(whole) = self.whole.take() {
                    self.out.extend_from_slice(&whole);
                }
                self.out.extend_from_slice(&out);
            }
        }
        if self.sse.stopped() {
            // Output protection withheld the rest; end the stream (and the
            // generation, by closing the backend connection).
            self.out.extend_from_slice(b"data: [DONE]\n\n");
            self.end("content_filter");
        }
    }

    fn pending(&self) -> usize {
        self.whole.as_ref().map_or(0, Bytes::len) + self.out.len()
    }

    /// The stream is over: its outcome, the client told why if the backend
    /// failed, and the request finalized.
    fn end(&mut self, outcome: &str) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(fin) = self.fin.as_mut() {
            fin.record.outcome = outcome.into();
        }
        if matches!(outcome, "timeout" | "upstream_error") {
            let event = format!(
                "data: {}\n\n",
                json!({"error": {"message": "the model backend stopped responding", "type": "server_error", "code": outcome}})
            );
            if let Some(whole) = self.whole.take() {
                self.out.extend_from_slice(&whole);
            }
            self.out.extend_from_slice(event.as_bytes());
        }
        self.finalize();
        // Closes the backend connection and frees the node's slot.
        self.upstream = None;
    }

    /// What the copying task did once the stream was over: the output
    /// report audited, the usage settled, the request recorded.
    fn finalize(&mut self) {
        let Some(mut fin) = self.fin.take() else {
            return;
        };
        if let Some(report) = self
            .sse
            .filter
            .as_ref()
            .map(|f| &f.report)
            .filter(|r| !r.is_empty())
        {
            let action = if self.sse.stopped() {
                "block"
            } else {
                report.action()
            };
            audit_llm(
                &self.llm.app,
                &fin.record,
                "llm_output",
                action,
                &report.summary(),
            );
            note_security(&mut fin.record, format!("output:{}", report.summary()));
        }
        fin.usage = self.sse.usage.or_else(|| {
            Some(Usage {
                prompt_tokens: fin.est_prompt_tokens,
                completion_tokens: self.sse.estimated_completion_tokens(),
            })
        });
    }
}

impl Drop for LlmStream {
    fn drop(&mut self) {
        // The client went away (its outcome is already
        // "client_disconnected"), or the stream ended.
        self.finalize();
    }
}

impl wafi_http_types::body::Body for LlmStream {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<wafi_http_types::body::Frame<Bytes>, std::io::Error>>> {
        use std::task::Poll;
        let this = &mut *self;
        if !this.done && this.deadline.as_mut().poll(cx).is_ready() {
            this.end("timeout");
        }
        // Within the coalescing window after a write, with nothing left to
        // hand over: wait for the window's end before reading the backend
        // again (what it sends meanwhile waits in the socket).
        if !this.done
            && this.pending() == 0
            && let Some(last) = this.last_write
        {
            let due = last + this.coalesce;
            if tokio::time::Instant::now() < due {
                let hold = this
                    .hold
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
                hold.as_mut().reset(due);
                if hold.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
            }
        }
        // Everything the backend has sent by now, up to one write's worth.
        // When coalescing, with output in hand (which goes out now), the
        // backend is read without asking to be woken: what it sends next
        // waits for the window's end instead of waking the stream for each
        // event. The caller polls again after the write, and the window's
        // timer (or a read with `cx`, once it has passed) takes over.
        let mut quiet = std::task::Context::from_waker(std::task::Waker::noop());
        while !this.done && this.pending() < STREAM_WRITE_MAX {
            let read_cx = if !this.coalesce.is_zero() && this.pending() > 0 {
                &mut quiet
            } else {
                &mut *cx
            };
            match wafi_common::future::Stream::poll_next(
                std::pin::Pin::new(&mut this.chunks),
                read_cx,
            ) {
                Poll::Ready(Some(Ok(chunk))) => this.take(chunk),
                Poll::Ready(Some(Err(_))) => this.end("upstream_error"),
                Poll::Ready(None) => {
                    if let Some(rest) = this.sse.finish() {
                        if let Some(whole) = this.whole.take() {
                            this.out.extend_from_slice(&whole);
                        }
                        this.out.extend_from_slice(&rest);
                    }
                    if this.sse.stopped() {
                        this.out.extend_from_slice(b"data: [DONE]\n\n");
                        this.end("content_filter");
                    } else {
                        this.end("completed");
                    }
                }
                Poll::Pending => {
                    if this.pending() == 0 {
                        // Idle: has the backend been silent too long?
                        while this.idle_timer.as_mut().poll(cx).is_ready() {
                            let due = this.last_data + this.idle;
                            if tokio::time::Instant::now() >= due {
                                this.end("timeout");
                                break;
                            }
                            this.idle_timer.as_mut().reset(due);
                        }
                    }
                    break;
                }
            }
        }
        let data = match this.whole.take() {
            Some(whole) => whole,
            None if !this.out.is_empty() => this.out.split().freeze(),
            None if this.done => return Poll::Ready(None),
            None => return Poll::Pending,
        };
        if !this.coalesce.is_zero() {
            this.last_write = Some(tokio::time::Instant::now());
        }
        Poll::Ready(Some(Ok(wafi_http_types::body::Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.done && self.pending() == 0
    }
}

/// Pass filtered stream output to the client: at once, or, when Content
/// Safety checks the stream, once the text in it has been analyzed (a
/// window at a time, and whatever is left at the end). Output that fails
/// the check is never sent: the client gets a `content_filter` chunk
/// instead. False when the client is gone.
async fn deliver(
    sse: &mut SseProcessor,
    held: &mut bytes::BytesMut,
    out: Option<Bytes>,
    last: bool,
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    imds: &wafi_http::client::Client,
) -> bool {
    if let Some(out) = out {
        held.extend_from_slice(&out);
    }
    if let Some(filter) = sse.filter.as_mut().filter(|f| f.checks_harm()) {
        let last = last || filter.stopped || held.windows(12).any(|w| w == b"data: [DONE]");
        match filter.harm_window(last) {
            Some(text) => {
                if let Err(stop) = filter.check_harm(imds, &text).await {
                    held.clear();
                    let end = format!("data: {stop}\n\n");
                    return tx.send(Ok(Bytes::from(end))).await.is_ok();
                }
            }
            // Not a window's worth yet: hold on.
            None if !last => return true,
            None => {}
        }
    }
    if held.is_empty() {
        return true;
    }
    tx.send(Ok(held.split().freeze())).await.is_ok()
}
