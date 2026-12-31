use onetdns_core::{BlockResponse, ClientInfo, FilterVerdict, Transport};
use onetdns_proto::{Name, RecordType};

use crate::engine::{BlockEngine, EngineParts, TypeSet, TypedNames};
use crate::loader::RpzZones;
use crate::names::{Edit, NameEdits};

pub(crate) fn client() -> ClientInfo<'static> {
    ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    }
}

pub(crate) fn name(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

pub(super) fn engine_with(parts: EngineParts) -> BlockEngine {
    BlockEngine::new(parts, BlockResponse::NxDomain)
}

pub(super) fn rpz_parts(zones: &[&str]) -> EngineParts {
    let mut read = RpzZones::default();
    zones.iter().for_each(|zone| read.read_text(zone));
    let mut parts = EngineParts::default();
    read.build(&mut parts, usize::MAX).unwrap();
    parts
}

pub(crate) fn typed_names<'a>(
    rules: impl IntoIterator<Item = (TypeSet, &'a str, u32)>,
) -> TypedNames {
    let rules = rules.into_iter().map(|(types, name, source)| {
        let mut edits = NameEdits::default();
        edits.push(Edit::Add(source), name);
        (types, edits)
    });
    TypedNames::build(rules, usize::MAX).unwrap()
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

pub(crate) fn branching_names(count: usize) -> impl Iterator<Item = String> + Clone {
    let digits = count.next_power_of_two().ilog2() as usize;
    (0..count).map(move |n| format!("{n:0digits$b}"))
}

pub(crate) fn least_room(mut fits: impl FnMut(usize) -> bool) -> usize {
    let (mut none, mut some) = (0usize, 1 << 26);
    while some - none > 1 {
        let room = none.midpoint(some);
        *(if fits(room) { &mut some } else { &mut none }) = room;
    }
    some
}
