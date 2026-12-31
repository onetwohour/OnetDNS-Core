use onetdns_core::Transport;
use onetdns_proto::Name;

use super::record::{encode, Entry, EventDiag, ACTION};
use crate::metrics::Action;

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

pub(crate) fn give_later_action(bytes: &mut [u8]) {
    bytes[ACTION] = Action::ALL.len() as u8;
}
