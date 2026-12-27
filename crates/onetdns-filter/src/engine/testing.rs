//! Engines and clients that the tests of several modules share.

use onetdns_core::{BlockResponse, ClientInfo, Transport};
use onetdns_proto::Name;

use crate::engine::{BlockEngine, EngineParts};

pub(super) fn client() -> ClientInfo<'static> {
    ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

pub(super) fn name(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

pub(super) fn engine_with(parts: EngineParts) -> BlockEngine {
    BlockEngine::new(parts, BlockResponse::NxDomain)
}

/// The text and the hits of the rules hit most.
pub(super) fn rule_hits(engine: &BlockEngine) -> Vec<(String, u64)> {
    let top = engine.top_rule_hits(20).into_iter();
    top.map(|hit| (hit.rule, hit.hits)).collect()
}
