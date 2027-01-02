//! Where a long prompt or answer is read: its detectors, joins and signature
//! rules take tens of milliseconds, too long for a connection's core.

use std::sync::{Arc, Mutex};

use wafi_common::json::Value;
use wafi_core::compute::Offload;

use super::LlmGuard;

/// A prompt or answer of `len` bytes goes where `offload` says for that many:
/// read inline, or on the compute pool.
pub struct Place {
    pub offload: Offload,
    pub len: usize,
}

/// The compute pool did not run the checks: it was full, and the request or
/// answer is to be refused where a check enforces.
#[derive(Debug)]
pub struct Unread;

/// A guard and where its checks are to read, or nowhere but here.
pub(super) type On<'a> = Option<(&'a Arc<LlmGuard>, &'a Place)>;

/// `read` of `json` by `guard`, where `on` says. On `Err`, `json` is as it
/// was, or null where `read` failed on the pool and took it along.
pub(super) async fn placed<T, F>(
    guard: &LlmGuard,
    on: On<'_>,
    json: &mut Value,
    read: F,
) -> Result<T, Unread>
where
    T: Send + 'static,
    F: FnOnce(&LlmGuard, &mut Value) -> T + Send + 'static,
{
    let far = on.filter(|(_, place)| !place.offload.runs_inline(place.len));
    let Some((shared, place)) = far else {
        return Ok(read(guard, json));
    };
    let body = Arc::new(Mutex::new(Some(std::mem::take(json))));
    let (shared, theirs) = (shared.clone(), body.clone());
    let done = place
        .offload
        .run(place.len, move || {
            let mut json = theirs.lock().unwrap().take()?;
            let out = read(&shared, &mut json);
            *theirs.lock().unwrap() = Some(json);
            Some(out)
        })
        .await;
    if let Some(back) = body.lock().ok().and_then(|mut body| body.take()) {
        *json = back;
    }
    done.ok().flatten().ok_or(Unread)
}
