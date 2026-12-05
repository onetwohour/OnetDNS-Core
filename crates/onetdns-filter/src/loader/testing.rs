//! Asking a built engine for a verdict, which the tests of several modules share.

use onetdns_core::{ClientInfo, FilterEngine, FilterVerdict, Transport};
use onetdns_proto::{Name, RecordType};

use crate::engine::BlockEngine;

pub(super) fn verdict(engine: &BlockEngine, q: &str) -> FilterVerdict {
    let client = ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    engine.verdict(&Name::from_str(q).unwrap(), RecordType::A, &client)
}
