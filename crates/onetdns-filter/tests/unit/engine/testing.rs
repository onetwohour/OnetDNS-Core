use onetdns_core::{BlockResponse, ClientInfo, FilterVerdict, Transport};
use onetdns_proto::{Name, RecordType};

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

pub(super) fn count(engine: &BlockEngine, asked: &str, client: ClientInfo) -> FilterVerdict {
    let mut key = crate::NameKey::default();
    let client = engine.client(client);
    let found = client.verdict_with_rule(&name(asked), RecordType::A, &mut key);
    found.count_hit();
    found.verdict
}

pub(super) fn rule_hits(engine: &BlockEngine) -> Vec<(String, u64)> {
    let top = engine.top_rule_hits(20).into_iter();
    top.map(|hit| (hit.rule, hit.hits)).collect()
}
