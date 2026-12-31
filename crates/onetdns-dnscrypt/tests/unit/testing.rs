use crate::server::{open, Packet};
use crate::{padded_len, seal_in_place, secretbox_open, unpadded_len, Provider};

pub(crate) fn pad(message: &[u8], len: usize) -> Vec<u8> {
    let mut padded = [message, &[0x80]].concat();
    padded.resize(len.max(padded_len(message.len())), 0);
    padded
}

pub(crate) fn txt_query(label: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.push(label.len() as u8);
    packet.extend_from_slice(label);
    packet.extend_from_slice(&[0, 0, 16, 0, 1]);
    packet
}

pub(crate) fn secretbox_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let mut boxed = [&[0; 16], plaintext].concat();
    seal_in_place(key, nonce, &mut boxed);
    boxed
}

pub(crate) fn unsealed(key: &[u8; 32], nonce: &[u8; 24], boxed: &[u8]) -> Option<Vec<u8>> {
    let mut boxed = boxed.to_vec();
    let padded = secretbox_open(key, nonce, &mut boxed)?;
    Some(padded[..unpadded_len(padded)?].to_vec())
}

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
