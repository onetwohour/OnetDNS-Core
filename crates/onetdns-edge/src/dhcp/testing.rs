//! Config, clients and messages that the tests of several modules share.

use std::net::Ipv4Addr;

use crate::dhcp::message::{
    DhcpMessage, DISCOVER, OPT_CLIENT_ID, OPT_MSG_TYPE, OPT_REQUESTED_IP, OPT_SERVER_ID, REQUEST,
};
use crate::dhcp::{Binding, ClientIdentity, DhcpConfig, Held};

pub(super) fn cfg() -> DhcpConfig {
    DhcpConfig {
        server_ip: Ipv4Addr::new(192, 168, 1, 1),
        range_start: Ipv4Addr::new(192, 168, 1, 100),
        range_end: Ipv4Addr::new(192, 168, 1, 102),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        router: Ipv4Addr::new(192, 168, 1, 1),
        dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
        lease_secs: 3600,
        tftp_server: None,
        boot_file: None,
        domain_name: None,
        dnr: Vec::new(),
        lease_file: None,
        static_file: None,
    }
}

pub(super) fn mac_for(index: usize) -> [u8; 6] {
    let bytes = (index as u64).to_be_bytes();
    [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

pub(super) fn identity_for(index: usize) -> ClientIdentity {
    ClientIdentity::Hardware(mac_for(index))
}

/// A lease as a peer sends it, from before leases had changes: it orders by its expiry.
pub(super) fn peer_lease(identity: ClientIdentity, mac: [u8; 6], ip: u32, expiry: u64) -> Binding {
    Binding {
        identity,
        changed: 0,
        expiry,
        held: Some(Held {
            mac,
            ip: Ipv4Addr::from(ip),
            hostname: None,
        }),
    }
}

pub(super) fn discover(mac: [u8; 6]) -> DhcpMessage {
    DhcpMessage {
        op: 1,
        xid: 0x1234,
        flags: 0x8000,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        chaddr: mac,
        client_identifier: None,
        options: vec![(OPT_MSG_TYPE, vec![DISCOVER])],
    }
}

pub(super) fn request(mac: [u8; 6], ip: [u8; 4], server_id: Option<[u8; 4]>) -> DhcpMessage {
    let mut opts = vec![
        (OPT_MSG_TYPE, vec![REQUEST]),
        (OPT_REQUESTED_IP, ip.to_vec()),
    ];
    if let Some(sid) = server_id {
        opts.push((OPT_SERVER_ID, sid.to_vec()));
    }
    let mut m = discover(mac);
    m.options = opts;
    m
}

pub(super) fn with_client_id(mut req: DhcpMessage, client_id: &[u8]) -> DhcpMessage {
    req.options.push((OPT_CLIENT_ID, client_id.to_vec()));
    DhcpMessage::parse(&req.encode()).expect("유효한 client identifier 요청")
}
