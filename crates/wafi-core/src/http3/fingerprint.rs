//! The JA4 of an HTTP/3 client: quinn's TLS session, reading the ClientHello
//! from the CRYPTO stream before rustls answers it. A refused fingerprint
//! gets no ServerHello (and costs no signature), as on TCP.

use std::any::Any;
use std::sync::{Arc, OnceLock};

use quinn::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn::{ConnectionId, Side, TransportErrorCode};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;

use crate::security::ja4::quic_fingerprint;

/// What one connection's ClientHello said, and whether it is let through.
pub(super) struct Hello {
    ja4: OnceLock<Arc<str>>,
    refuse: Box<dyn Fn(&str) -> bool + Send + Sync>,
}

impl Hello {
    pub(super) fn new(refuse: impl Fn(&str) -> bool + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            ja4: OnceLock::new(),
            refuse: Box::new(refuse),
        })
    }

    pub(super) fn ja4(&self) -> Option<Arc<str>> {
        self.ja4.get().cloned()
    }
}

/// `server` for one connection, fingerprinting its client into `hello`.
pub(super) fn fingerprinting(
    server: &quinn::ServerConfig,
    hello: Arc<Hello>,
) -> Arc<quinn::ServerConfig> {
    let mut server = server.clone();
    server.crypto = Arc::new(Config {
        tls: server.crypto.clone(),
        hello,
    });
    Arc::new(server)
}

struct Config {
    tls: Arc<dyn crypto::ServerConfig>,
    hello: Arc<Hello>,
}

impl crypto::ServerConfig for Config {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.tls.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.tls.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        Box::new(Session {
            tls: self.tls.clone().start_session(version, params),
            hello: self.hello.clone(),
            seen: Some(Vec::new()),
        })
    }
}

struct Session {
    tls: Box<dyn crypto::Session>,
    hello: Arc<Hello>,
    /// The CRYPTO stream so far, until the ClientHello is whole.
    seen: Option<Vec<u8>>,
}

impl crypto::Session for Session {
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if let Some(seen) = &mut self.seen {
            seen.extend_from_slice(buf);
            let refused = |reason: &str| TransportError {
                code: TransportErrorCode::CONNECTION_REFUSED,
                frame: None,
                reason: reason.to_string(),
            };
            if let Some(ja4) = quic_fingerprint(seen).map_err(refused)? {
                if (self.hello.refuse)(&ja4) {
                    return Err(refused("refused"));
                }
                let _ = self.hello.ja4.set(ja4.into());
                self.seen = None;
            }
        }
        self.tls.read_handshake(buf)
    }

    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.tls.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.tls.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.tls.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.tls.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.tls.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.tls.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.tls.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.tls.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.tls.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.tls.export_keying_material(output, label, context)
    }
}
