//! Reading a dispatcher's action (`x-wafi-selector`) from the request.

use super::declares_body;
use crate::App;
use bytes::Bytes;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use wafi_http::body::Body;
use wafi_http::router::Request;
use wafi_http_types::StatusCode;
use wafi_http_types::header;

/// A request body held for the handler after the guard read it: the bytes as
/// sent, their budget released once the handler takes them.
pub(super) struct HeldBody {
    pub(super) data: Option<Bytes>,
    pub(super) permit: Option<crate::bulkhead::MemoryPermit>,
}

impl wafi_http_types::body::Body for HeldBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<wafi_http_types::body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        this.permit = None;
        std::task::Poll::Ready(
            this.data
                .take()
                .map(|d| Ok(wafi_http_types::body::Frame::data(d))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> wafi_http_types::body::SizeHint {
        wafi_http_types::body::SizeHint::with_exact(
            self.data.as_ref().map_or(0, |d| d.len() as u64),
        )
    }
}

/// Read a dispatcher's action (`x-wafi-selector`), buffering the body under
/// the site's limit, the body budget and the read timeout where it is
/// needed; the request keeps the bytes as sent. `Err` is the refusal's
/// status and reason.
#[cold]
#[inline(never)]
pub(super) async fn read_selector(
    app: &Arc<App>,
    req: &mut Request,
    selector: Arc<crate::api::Selector>,
    (query, headers): (&str, &[(String, String)]),
    limit: usize,
    (budget, ip): (&Arc<crate::bulkhead::MemoryBudget>, IpAddr),
) -> Result<crate::api::Reading, (StatusCode, &'static str)> {
    use wafi_common::future::StreamExt;
    if !selector.needs_body() || !declares_body(req.headers(), req.body()) {
        return Ok(selector.read(query, headers, b""));
    }
    if crate::grpc::is_grpc(req.headers()) {
        return Ok(crate::api::Reading::unreadable("a gRPC body"));
    }
    let busy = (StatusCode::SERVICE_UNAVAILABLE, "gateway busy");
    let too_large = (StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > limit) {
        return Err(too_large);
    }
    let mut permit = budget.try_reserve(declared.unwrap_or(0)).ok_or(busy)?;
    let mut stream = std::mem::take(req.body_mut()).into_data_stream();
    let mut buf = bytes::BytesMut::with_capacity(declared.unwrap_or(0).min(64 * 1024));
    let read = async {
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|_| (StatusCode::BAD_REQUEST, "failed to read request body"))?;
            let len = buf.len().saturating_add(chunk.len());
            if len > limit {
                return Err(too_large);
            }
            if len > permit.reserved() && !permit.try_grow(len - permit.reserved()) {
                return Err(busy);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(())
    };
    let timeout = Duration::from_millis(app.config.edge.body_read_timeout_ms);
    tokio::time::timeout(timeout, read).await.map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "request body was not received in time",
        )
    })??;
    let body = buf.freeze();
    permit.shrink_to(body.len());
    *req.body_mut() = Body::new(HeldBody {
        data: (!body.is_empty()).then(|| body.clone()),
        permit: Some(permit),
    });
    let (sent, query, headers_read) = (req.headers().clone(), query.to_owned(), headers.to_vec());
    let budget = budget.clone();
    let ratio = app.config.edge.max_decompression_ratio;
    let cost = if crate::coding::codings(&sent).is_empty() {
        body.len()
    } else {
        crate::coding::ratio_limit(body.len(), limit, ratio)
    };
    let pool = crate::compute::Offload::new(
        &app.compute.check,
        app.config.edge.waf_offload_bytes,
        app.compute.client_key(ip),
    );
    pool.run(cost, move || {
        match crate::coding::decoded_with_budget(&sent, &body, limit, ratio, Some(&budget)) {
            Ok((decoded, _permit)) => Ok(selector.read(&query, &headers_read, &decoded)),
            Err(crate::coding::CodingError::BudgetExceeded) => Err(()),
            Err(_) => Ok(crate::api::Reading::unreadable(
                "the body's content coding cannot be removed",
            )),
        }
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(busy)
}
