use std::alloc::System;

use onetdns_core::test_alloc::Counting;
use onetdns_core::{ClientInfo, FilterVerdict, Transport};
use onetdns_proto::{Name, RecordType};

use crate::engine::testing::branching_names;
use crate::engine::BlockEngine;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

pub(super) fn verdict(engine: &BlockEngine, q: &str) -> FilterVerdict {
    let client = ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    engine.verdict(&Name::from_str(q).unwrap(), RecordType::A, &client)
}

pub(super) fn zone_of_addresses(mark: &str) -> String {
    let owners = branching_names(1 << 9).enumerate();
    let records = owners.flat_map(|(n, name)| {
        let set = (0..9).filter(move |bit| n >> bit & 1 == 1);
        set.map(move |bit| format!("{name}{mark} A 192.0.2.{bit}\n"))
    });
    records.collect()
}
