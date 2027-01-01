//! 103 Early Hints (RFC 8297): the `Link` fields an upstream sends ahead of
//! its answer, passed on so that a client preloads while the answer is made.
//!
//! A server that may send them puts an [`EarlyHints`] into a request's
//! extensions (HTTP/2 and HTTP/3; HTTP/1.1 clients get none, as many
//! mishandle interim responses). The HTTP/1.1 client hands each 103 it reads
//! to the [`EarlyHints`] in the extensions of the request it sends.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use wafi_http_types::HeaderMap;
use wafi_http_types::header::LINK;

/// The most 103 responses passed on for one request.
const MAX_RESPONSES: usize = 4;
/// The most `Link` bytes in one of them.
const MAX_LINK_BYTES: usize = 8 * 1024;

type Send103 = dyn Fn(HeaderMap) + std::marker::Send + Sync;

/// Sends 103 responses to one request's client.
#[derive(Clone)]
pub struct EarlyHints(Arc<Inner>);

struct Inner {
    sent: AtomicUsize,
    send: Box<Send103>,
}

impl EarlyHints {
    pub fn new(send: impl Fn(HeaderMap) + std::marker::Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            sent: AtomicUsize::new(0),
            send: Box::new(send),
        }))
    }

    /// Passes on the `Link` fields of an interim response, within the caps;
    /// its other fields stay behind.
    pub fn send(&self, interim: &HeaderMap) {
        let mut links = HeaderMap::new();
        let mut bytes = 0;
        for value in interim.get_all(LINK) {
            bytes += value.len();
            if bytes > MAX_LINK_BYTES {
                break;
            }
            links.append(LINK, value.clone());
        }
        if !links.is_empty() && self.0.sent.fetch_add(1, Ordering::Relaxed) < MAX_RESPONSES {
            (self.0.send)(links);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use wafi_http_types::HeaderValue;

    #[test]
    fn only_links_within_the_caps_pass() {
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        let hints = EarlyHints::new(move |h| seen.lock().unwrap().push(h));
        let mut interim = HeaderMap::new();
        interim.append(LINK, HeaderValue::from_static("</a.css>; rel=preload"));
        interim.insert("set-cookie", HeaderValue::from_static("x=1"));
        let mut none = HeaderMap::new();
        none.insert("x-other", HeaderValue::from_static("1"));
        hints.send(&none);
        for _ in 0..6 {
            hints.send(&interim);
        }
        let got = got.lock().unwrap();
        assert_eq!(got.len(), MAX_RESPONSES);
        assert!(got.iter().all(|h| h.len() == 1 && h.contains_key(LINK)));
    }
}
