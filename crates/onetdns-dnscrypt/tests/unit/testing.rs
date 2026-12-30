use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::server::{open, Handler, Local, Packet};
use crate::{padded_len, seal_in_place, secretbox_open, unpadded_len, Provider};

pub(crate) fn pad(message: &[u8], len: usize) -> Vec<u8> {
    let mut padded = [message, &[0x80]].concat();
    padded.resize(len.max(padded_len(message.len())), 0);
    padded
}

pub(crate) fn secretbox_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let mut boxed = [&[0; 16], plaintext].concat();
    seal_in_place(key, nonce, &mut boxed);
    boxed
}

/// The message `boxed` holds, without its padding.
pub(crate) fn unsealed(key: &[u8; 32], nonce: &[u8; 24], boxed: &[u8]) -> Option<Vec<u8>> {
    let mut boxed = boxed.to_vec();
    let padded = secretbox_open(key, nonce, &mut boxed)?;
    Some(padded[..unpadded_len(padded)?].to_vec())
}

/// What a server whose handler makes `answer` of a query sends back for `packet`.
pub(crate) fn respond(
    provider: &Provider,
    packet: &[u8],
    answer: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    match open(
        provider,
        &mut packet.to_vec(),
        usize::from(u16::MAX),
        || true,
    )? {
        Packet::Query(message, envelope) => {
            let mut out = Vec::new();
            envelope.seal(&answer(message)?, &mut out).then_some(out)
        }
        Packet::Certificate(answer) => Some(answer),
    }
}

/// Leaves every query to `resolve`, which `answer` answers.
pub(crate) struct Answering<F> {
    pub(crate) answer: F,
    pub(crate) allow: Arc<AtomicBool>,
    pub(crate) drop: bool,
}

impl<F: Fn(&[u8]) -> Option<Vec<u8>>> Answering<F> {
    /// Gating nothing.
    pub(crate) fn new(answer: F) -> Self {
        Answering {
            answer,
            allow: Arc::new(AtomicBool::new(true)),
            drop: false,
        }
    }
}

impl<F: Fn(&[u8]) -> Option<Vec<u8>>> Handler for Answering<F> {
    fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
        Local::Resolve
    }

    fn resolve(&self, query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
        (self.answer)(query)
    }

    fn allowed(&self, _src: SocketAddr) -> bool {
        self.allow.load(Ordering::Relaxed)
    }

    fn drops(&self, _src: SocketAddr) -> bool {
        self.drop
    }
}
