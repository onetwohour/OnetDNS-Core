//! Config, clients and messages that the tests of several modules share.

use crate::dhcp6::message::{
    Dhcp6Message, MAX_STANDARD_IPV6_UDP_PAYLOAD, OPT_CLIENT_ID, OPT_IA_NA, SOLICIT,
};
use crate::dhcp6::pool::Ia;
use crate::dhcp6::{make_server_duid, Dhcp6Config};

/// Request filled to near the maximum datagram with small options the RFC says to ignore.
pub(super) fn unknown_option_flood_wire(count: usize) -> Vec<u8> {
    let mut wire = solicit(b"unknown-flood", [0, 0, 0, 1]).encode();
    for _ in 0..count {
        wire.extend_from_slice(&65_000u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
    }
    assert!(wire.len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
    wire
}

pub(super) fn ia(duid: &[u8], iaid: [u8; 4]) -> Ia {
    Ia::new(duid, iaid).expect("올바른 DUID")
}

pub(super) fn cfg() -> Dhcp6Config {
    Dhcp6Config {
        server_duid: make_server_duid(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
        range_start: "2001:db8::100".parse().unwrap(),
        range_end: "2001:db8::102".parse().unwrap(),
        dns: vec!["2001:db8::1".parse().unwrap()],
        dnr: Vec::new(),
        interface_index: 0,
        lease_secs: 3600,
        lease_file: None,
    }
}

pub(super) fn solicit(duid: &[u8], iaid: [u8; 4]) -> Dhcp6Message {
    let mut ia = Vec::new();
    ia.extend_from_slice(&iaid);
    ia.extend_from_slice(&[0u8; 8]);
    Dhcp6Message {
        msg_type: SOLICIT,
        txid: [1, 2, 3],
        options: vec![(OPT_CLIENT_ID, duid.to_vec()), (OPT_IA_NA, ia)],
    }
}
