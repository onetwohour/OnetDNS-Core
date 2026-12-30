//! Records that the tests of several query log modules share.

use onetdns_core::Transport;
use onetdns_proto::Name;

use super::record::{encode, Entry, EventDiag, ACTION};
use crate::metrics::Action;

/// `count` records from `first_id`; name and timestamp come from the ID.
pub(super) fn batch(first_id: u64, count: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for id in first_id..first_id + count {
        let name = Name::from_str(&format!("q{id}.example")).unwrap();
        encode(
            &mut out,
            &Entry {
                ts_us: id,
                latency_us: 0,
                transport: Transport::Do53Udp,
                action: Action::Resolved,
                client: "192.0.2.1".parse().unwrap(),
                qname: Some(name.as_uncompressed_wire()),
                qtype: None,
                stat: false,
                diag: &EventDiag::default(),
            },
        );
    }
    out
}

/// Gives the record at the start of `bytes` an action only a later version knows.
pub(crate) fn give_later_action(bytes: &mut [u8]) {
    bytes[ACTION] = Action::ALL.len() as u8;
}
