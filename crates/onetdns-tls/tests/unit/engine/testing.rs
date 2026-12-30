//! Peers, tickets, and flight edits the tests of several modules share.

use std::sync::Arc;

use super::{Handshake, Level, Output, SecretPair};
use crate::config::{ClientConfig, ServerConfig, ServerResumption};
use crate::msg::consts::*;
use crate::msg::{ClientHello, ServerHello, HRR_RANDOM};
use crate::session::{ResumptionState, Ticketer, TlsSession};
use crate::testing::{handshake_messages, insecure_test_client, self_signed_server};
use crate::TlsError;

pub(super) fn server_config() -> ServerConfig {
    self_signed_server("localhost").with_alpn(vec![b"doq".to_vec()])
}

pub(super) fn client_config() -> ClientConfig {
    ClientConfig {
        alpn: vec![b"doq".to_vec()],
        ..insecure_test_client("localhost")
    }
}

pub(super) fn quic_server(cfg: impl Into<Arc<ServerConfig>>) -> Handshake {
    Handshake::server(cfg.into(), Some(b"stp".to_vec())).unwrap()
}

pub(super) fn quic_client(cfg: ClientConfig) -> Handshake {
    Handshake::client(cfg, Some(b"ctp".to_vec())).unwrap()
}

impl Handshake {
    /// The handshake data in the output, which keeps the secrets.
    pub(super) fn take_crypto(&mut self) -> Vec<(Level, Vec<u8>)> {
        let mut crypto = Vec::new();
        self.common.output.retain_mut(|output| match output {
            Output::Send(level, data) => {
                crypto.push((*level, std::mem::take(data)));
                false
            }
            Output::Secrets(_) => true,
        });
        crypto
    }

    /// The secrets in the output, which keeps the handshake data.
    pub(super) fn take_secrets(&mut self) -> Vec<SecretPair> {
        let mut secrets = Vec::new();
        self.common.output.retain(|output| match output {
            Output::Secrets(pair) => {
                secrets.push(pair.clone());
                false
            }
            Output::Send(..) => true,
        });
        secrets
    }

    pub(super) fn take_hello(&mut self) -> ClientHello {
        let (level, data) = self.take_crypto().remove(0);
        assert_eq!(level, Level::Initial);
        ClientHello::from_handshake(&handshake_messages(&data)[0]).unwrap()
    }

    /// Hands `peer` the handshake data in the output, up to the first error.
    pub(super) fn send_to(&mut self, peer: &mut Handshake) -> Result<(), TlsError> {
        self.take_crypto()
            .into_iter()
            .try_for_each(|(level, data)| peer.provide(level, &data))
    }

    /// The ServerHello or HelloRetryRequest a server sends for `hello`. It sends nothing for one it
    /// refuses.
    pub(super) fn answer(&mut self, hello: &ClientHello) -> Result<ServerHello, TlsError> {
        let result = self.provide(Level::Initial, &hello.to_handshake().encode());
        let crypto = self.take_crypto();
        assert_eq!(crypto.is_empty(), result.is_err());
        result?;
        assert_eq!(crypto[0].0, Level::Initial);
        ServerHello::from_handshake(&handshake_messages(&crypto[0].1)[0])
    }
}

/// Runs the handshake to its end. Returns the secrets both sides came to; a ticket stays in the
/// output of the server.
pub(super) fn run_handshake(client: &mut Handshake, server: &mut Handshake) -> Vec<SecretPair> {
    client.send_to(server).unwrap();
    server.send_to(client).unwrap();
    client.send_to(server).unwrap();
    assert!(client.is_complete() && server.is_complete());
    let secrets = client.take_secrets();
    assert_eq!(secrets, server.take_secrets());
    secrets
}

pub(super) fn is_retry(reply: ServerHello) -> bool {
    reply.random == HRR_RANDOM
}

pub(super) fn remove_extension(hello: &mut ClientHello, ext_type: u16) {
    let extensions = &mut hello.extensions;
    extensions.retain(|extension| extension.ext_type != ext_type);
}

/// A server that resumes, and a session from a ticket of its own. The ticket holds what `edit`
/// makes of the state, and a PSK as long as the hash of its suite.
pub(super) fn resumable_pair(
    edit: impl FnOnce(&mut ResumptionState),
) -> (ServerConfig, TlsSession) {
    let now = onetdns_core::unix_now_ms();
    let mut state = ResumptionState {
        server_name: Some("localhost".to_string()),
        suite: TLS_AES_128_GCM_SHA256,
        psk: Vec::new(),
        alpn: Some(b"doq".to_vec()),
        issued_ms: now,
        age_add: 0x0102_0304,
        lifetime_secs: 120,
        max_early_data: u32::MAX,
    };
    edit(&mut state);
    state.psk = vec![0x44; state.hash().unwrap().len()];
    let resumption = ServerResumption {
        ticketer: Arc::new(Ticketer::new()),
        lifetime_secs: state.lifetime_secs,
        max_early_data: state.max_early_data,
    };
    let session = TlsSession {
        server_name: "localhost".to_string(),
        suite: state.suite,
        psk: state.psk.clone(),
        ticket: resumption.ticketer.seal(&state).unwrap(),
        lifetime_secs: state.lifetime_secs,
        age_add: state.age_add,
        max_early_data: state.max_early_data,
        alpn: state.alpn.clone(),
        server_transport_params: b"stp".to_vec(),
        obtained_at_ms: now,
    };
    (server_config().with_resumption(resumption), session)
}

/// Offers `session`, with early data when its protocol comes first.
pub(super) fn resuming(session: TlsSession) -> ClientConfig {
    ClientConfig {
        alpn: vec![b"doq".to_vec(), b"h3".to_vec()],
        session: Some(session),
        enable_early_data: true,
        ..insecure_test_client("localhost")
    }
}
