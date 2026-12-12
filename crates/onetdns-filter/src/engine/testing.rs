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
