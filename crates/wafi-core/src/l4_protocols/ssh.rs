use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use super::{
    CompiledProtocolPolicy, InspectAction, PreConnectOutcome, ProtocolInspector, ProtocolMetrics,
};

// ============================================================================
// SSH Wire Protocol (RFC 4253 §4.2 Banner Inspection & Tarpit)
// ============================================================================

const SSH_MAX_BANNER_BYTES: usize = 255;

pub(super) async fn pre_connect_ssh<S>(
    client: &mut S,
    peer: SocketAddr,
    policy: Arc<CompiledProtocolPolicy>,
    metrics: ProtocolMetrics,
) -> anyhow::Result<PreConnectOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw = Vec::with_capacity(64);
    let read_res = tokio::time::timeout(policy.ssh_banner_timeout, async {
        let mut byte = [0u8; 1];
        while raw.len() < SSH_MAX_BANNER_BYTES {
            let n = client.read(&mut byte).await?;
            if n == 0 {
                return Ok::<bool, std::io::Error>(false);
            }
            raw.push(byte[0]);
            if byte[0] == b'\n' {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await;

    // Closed or reset before a byte: nothing to refuse (a health probe). A
    // client silent to the end may only be waiting for the server's banner,
    // which comes after its own here: recorded, not held against it.
    if raw.is_empty() && read_res.is_ok() {
        return Ok(PreConnectOutcome::Gone);
    }
    let silent = raw.is_empty();

    let reject_reason: Option<&'static str> = match read_res {
        Err(_) => Some("banner_timeout"),
        Ok(Err(_)) | Ok(Ok(false)) => Some("bad_banner"),
        Ok(Ok(true)) => {
            let line = std::str::from_utf8(&raw)
                .ok()
                .map(|s| s.trim_end_matches(['\r', '\n']));
            match line {
                None => Some("bad_banner"),
                Some(banner) if !banner.starts_with("SSH-") => Some("bad_banner"),
                Some(banner) if policy.ssh_require_v2 && !banner.starts_with("SSH-2.0-") => {
                    Some("unsupported_version")
                }
                Some(banner) => {
                    let lower = banner.to_ascii_lowercase();
                    if policy.ssh_blocked_clients.iter().any(|b| lower.contains(b)) {
                        Some("blocked_client")
                    } else if !policy.ssh_allowed_clients.is_empty()
                        && !policy.ssh_allowed_clients.iter().any(|a| lower.contains(a))
                    {
                        Some("client_not_allowed")
                    } else {
                        None
                    }
                }
            }
        }
    };

    if let Some(reason) = reject_reason {
        let preview = String::from_utf8_lossy(&raw)
            .trim_end_matches(['\r', '\n'])
            .chars()
            .take(80)
            .collect::<String>();
        let blocked = metrics
            .blocked
            .with_label_values(&[policy.listener.as_str(), "ssh", reason]);
        if silent {
            blocked.inc_unscored();
        } else {
            blocked.inc();
        }
        tracing::warn!(
            listener = %policy.listener,
            protocol = "ssh",
            %peer,
            reason,
            banner = %preview,
            "blocked SSH connection during banner inspection"
        );
        if !policy.ssh_tarpit.is_zero() {
            tokio::time::sleep(policy.ssh_tarpit).await;
        }
        return Ok(PreConnectOutcome::Blocked("protocol_blocked"));
    }

    let client_banner = String::from_utf8_lossy(&raw)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    metrics
        .commands
        .with_label_values(&[policy.listener.as_str(), "ssh", "handshake"])
        .inc();
    tracing::info!(
        listener = %policy.listener,
        protocol = "ssh",
        %peer,
        %client_banner,
        "SSH-2.0 client banner accepted"
    );

    Ok(PreConnectOutcome::Continue {
        route_key: None,
        prefetched: Bytes::from(raw),
        inspector: Box::new(SshInspector {
            peer,
            listener: policy.listener.clone(),
            client_banner,
            server_banner_buf: Vec::with_capacity(64),
            seen_server_banner: false,
        }),
    })
}

struct SshInspector {
    peer: SocketAddr,
    listener: String,
    client_banner: String,
    server_banner_buf: Vec<u8>,
    seen_server_banner: bool,
}

impl ProtocolInspector for SshInspector {
    fn is_passthrough(&self) -> bool {
        self.seen_server_banner
    }

    fn on_client(&mut self, data: &[u8]) -> InspectAction {
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }

    fn on_upstream(&mut self, data: &[u8]) -> InspectAction {
        if !self.seen_server_banner {
            for &b in data {
                if self.server_banner_buf.len() < SSH_MAX_BANNER_BYTES {
                    self.server_banner_buf.push(b);
                }
                if b == b'\n' || self.server_banner_buf.len() >= SSH_MAX_BANNER_BYTES {
                    self.seen_server_banner = true;
                    let server_banner = String::from_utf8_lossy(&self.server_banner_buf)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    tracing::info!(
                        listener = %self.listener,
                        protocol = "ssh",
                        peer = %self.peer,
                        client_banner = %self.client_banner,
                        %server_banner,
                        "SSH server banner observed; switching to raw encrypted relay"
                    );
                    self.server_banner_buf.clear();
                    self.server_banner_buf.shrink_to_fit();
                    break;
                }
            }
        }
        InspectAction {
            forward: Bytes::copy_from_slice(data),
            ..Default::default()
        }
    }
}
