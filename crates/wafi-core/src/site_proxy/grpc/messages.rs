//! The WAF on the messages of a gRPC call judged one at a time. Protobuf
//! messages that stream after the first ones: the call's head was judged
//! with the first, so a message is probed with the rules that read its
//! fields, and evaluated in full only when one could match. Messages of the
//! JSON codec: every one is a JSON request body, evaluated as such. Full
//! evaluations are rationed by the bytes the call has sent.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use wafi_http_types::request::Parts;
use wafi_http_types::{HeaderMap, Uri};

use super::super::body_checks::body_phase;
use super::WAF_RULE;
use crate::App;
use crate::api::GrpcRefusal;
use crate::security::Denial;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::waf::{MessageProbe, Mode, ProtocolValues, Waf};

/// Full evaluations a call may have without waiting...
const BURST: u64 = 64;
/// ...and one more for each this many bytes of its messages.
const BYTES_PER_EVALUATION: u64 = 1024;
/// The wait before each one past that: at most 100 a second for a call.
const OVERDRAWN_WAIT: Duration = Duration::from_millis(10);

/// What a message asks of the WAF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Needed {
    Nothing,
    Evaluation,
    EvaluationAfterWait,
}

/// The refusal of a call at a message the WAF's rules matched or could not
/// be asked about.
pub(super) fn refusal(message: &str) -> GrpcRefusal {
    GrpcRefusal {
        rule: WAF_RULE.into(),
        grpc_status: crate::grpc::code::PERMISSION_DENIED,
        message: message.into(),
        service: None,
        method: None,
    }
}

/// Record that a blocking WAF refuses a call at a message it cannot read.
pub(super) async fn unjudged(
    app: &Arc<App>,
    ctx: &RequestContext,
    (method, uri, headers): (&str, &Uri, &HeaderMap),
    ip: IpAddr,
) -> GrpcRefusal {
    let refusal = refusal("request blocked: a message could not be inspected");
    let event = SecurityEvent::new(ctx, method, uri, headers, "block", "waf", 403)
        .rule("grpc.incomplete_inspection")
        .detail(refusal.message.clone());
    app.security.refused(event, ip, false).await;
    refusal
}

pub(super) struct LaterMessages {
    waf: Arc<Waf>,
    mode: Mode,
    head: Parts,
    peer: SocketAddr,
    probe: MessageProbe,
    bytes: u64,
    evaluations: u64,
}

impl LaterMessages {
    pub(super) fn new(waf: &Arc<Waf>, mode: Mode, mut head: Parts, peer: SocketAddr) -> Self {
        head.extensions.insert(crate::waf::Messages);
        Self {
            probe: waf.message_probe(),
            waf: Arc::clone(waf),
            mode,
            head,
            peer,
            bytes: 0,
            evaluations: 0,
        }
    }

    /// `large`: too long to probe on this thread.
    fn needed(&mut self, values: &[(String, String)], bytes: usize, large: bool) -> Needed {
        self.bytes += bytes as u64;
        if values.is_empty() || !large && !self.probe.could_match(values) {
            return Needed::Nothing;
        }
        self.evaluation()
    }

    fn evaluation(&mut self) -> Needed {
        self.evaluations += 1;
        if self.evaluations > BURST + self.bytes / BYTES_PER_EVALUATION {
            Needed::EvaluationAfterWait
        } else {
            Needed::Evaluation
        }
    }

    /// Judge a JSON message of `bytes` bytes on the wire as the request's
    /// body; the refusal, if the rules refuse it. The first goes on with the
    /// head's transaction, when `head` still holds it.
    pub(super) async fn refuses_json(
        &mut self,
        app: &Arc<App>,
        ctx: &RequestContext,
        message: &[u8],
        bytes: usize,
    ) -> Option<(String, Denial)> {
        self.bytes += bytes as u64;
        if self.evaluation() == Needed::EvaluationAfterWait {
            tokio::time::sleep(OVERDRAWN_WAIT).await;
        }
        let as_json: ProtocolValues =
            vec![(crate::waf::JSON_BODY.to_string(), String::new())].into();
        let refused = Box::pin(body_phase(
            app,
            ctx,
            &self.waf,
            self.mode,
            &self.head,
            self.peer,
            (message, Some(&as_json)),
        ))
        .await;
        self.head.extensions.remove::<crate::waf::PendingHead>();
        refused
    }

    /// Judge a message of `bytes` bytes with the text fields `values`;
    /// whether it is refused.
    pub(super) async fn refuses(
        &mut self,
        app: &Arc<App>,
        ctx: &RequestContext,
        values: Vec<(String, String)>,
        bytes: usize,
    ) -> bool {
        // A long one goes straight to the WAF's threads.
        let offload = app.config.edge.waf_offload_bytes;
        match self.needed(&values, bytes, offload > 0 && bytes > offload) {
            Needed::Nothing => return false,
            Needed::EvaluationAfterWait => tokio::time::sleep(OVERDRAWN_WAIT).await,
            Needed::Evaluation => {}
        }
        let values: ProtocolValues = values.into();
        Box::pin(body_phase(
            app,
            ctx,
            &self.waf,
            self.mode,
            &self.head,
            self.peer,
            (b"", Some(&values)),
        ))
        .await
        .is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::WafConfig;

    fn later() -> LaterMessages {
        later_with("SecRule GRPC_FIELDS \"@contains marker\" \"id:1000001,phase:2,deny\"\n")
    }

    fn later_with(text: &str) -> LaterMessages {
        let rules = wafi_common::scratch::Scratch::file("grpc-messages", "conf");
        std::fs::write(rules.path(), text).unwrap();
        let config = WafConfig {
            crs: None,
            semantic: true,
            before_crs: Vec::new(),
            rules: vec![rules.path().to_path_buf()],
        };
        let tuning = crate::security::waf_tuning::generate(&[]).unwrap();
        let waf = Arc::new(Waf::load(&config, 1 << 20, &tuning).unwrap());
        let (head, ()) = wafi_http_types::Request::builder()
            .method("POST")
            .uri("http://grpc.test/a.B/C")
            .body(())
            .unwrap()
            .into_parts();
        LaterMessages::new(&waf, Mode::Block, head, "127.0.0.1:1".parse().unwrap())
    }

    /// The full evaluations `count` messages of `text` cost, and how many of
    /// them without waiting; and the messages' bytes.
    fn evaluations(text: &str, count: usize) -> (usize, usize, usize) {
        let mut later = later();
        let values = vec![("GRPC_FIELD:1".to_string(), text.to_string())];
        let bytes = text.len() + 7;
        let needed: Vec<Needed> = (0..count)
            .map(|_| later.needed(&values, bytes, false))
            .collect();
        let all = needed.iter().filter(|n| **n != Needed::Nothing).count();
        let at_once = needed.iter().filter(|n| **n == Needed::Evaluation).count();
        (all, at_once, count * bytes)
    }

    #[test]
    fn evaluations_are_bounded_by_the_bytes_sent() {
        // Nothing a rule could match: however many messages, no evaluation.
        assert_eq!(evaluations("hello", 5000).0, 0);
        // A match is evaluated, each one; past the allowance, after a wait.
        let (all, at_once, bytes) = evaluations("a marker", 5000);
        assert_eq!(all, 5000);
        let allowance = (BURST + bytes as u64 / BYTES_PER_EVALUATION) as usize;
        assert!(at_once <= allowance, "{at_once} for {bytes} bytes");
        assert!(at_once >= BURST as usize, "{at_once}");
        // The semantic rules are asked too.
        assert_eq!(evaluations("' UNION SELECT password FROM users--", 3).0, 3);
        // A message without text fields costs nothing.
        assert_eq!(later().needed(&[], 5, true), Needed::Nothing);
        // JSON messages are all evaluated, rationed the same way.
        let mut json = later();
        let waits = (0..200).filter(|_| {
            json.bytes += 2;
            json.evaluation() == Needed::EvaluationAfterWait
        });
        assert_eq!(waits.count(), 200 - BURST as usize);
    }

    /// With ModSecurity's audit log on, each message is judged, and the log
    /// keeps those a rule matched.
    #[tokio::test]
    async fn only_matched_messages_are_written_to_the_audit_log() {
        let dir = wafi_common::scratch::Scratch::dir("grpc-audit");
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("audit.log");
        let mut later = later_with(&format!(
            "SecAuditEngine On\nSecAuditLogParts ABZ\nSecAuditLog {}\n\
             SecRule ARGS \"@contains marker\" \"id:1000001,phase:2,pass,log,msg:'marker'\"\n",
            log.display()
        ));
        let app = crate::App::new(crate::config::Config::default(), "admin".into()).unwrap();
        let ctx = RequestContext::default();
        for text in ["a", "marker one", "b", "c", "marker two", "d"] {
            let message = format!("{{\"v\":\"{text}\"}}");
            let refused = later
                .refuses_json(&app, &ctx, message.as_bytes(), message.len())
                .await;
            assert!(refused.is_none(), "{text}");
        }
        let written = std::fs::read_to_string(log).unwrap();
        assert_eq!(written.matches("-A--").count(), 2, "{written}");
    }
}
