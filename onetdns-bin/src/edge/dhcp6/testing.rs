//! Config, clients and messages that the tests of several modules share.

use std::net::Ipv6Addr;

use crate::edge::dhcp6::message::{
    Options, Request, OPT_CLIENT_ID, OPT_IA_ADDR, OPT_IA_NA, SOLICIT,
};
use crate::edge::dhcp6::pool::Ia;
use crate::edge::dhcp6::{make_server_duid, reply, Dhcp6Config, Lease6Pool};

#[derive(Clone)]
pub(super) struct Message {
    pub(super) msg_type: u8,
    pub(super) txid: [u8; 3],
    pub(super) options: Vec<(u16, Vec<u8>)>,
}

impl Message {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut wire = vec![self.msg_type];
        wire.extend_from_slice(&self.txid);
        for (code, data) in &self.options {
            wire.extend_from_slice(&code.to_be_bytes());
            wire.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            wire.extend_from_slice(data);
        }
        wire
    }

    pub(super) fn decode(wire: &[u8]) -> Self {
        Self {
            msg_type: wire[0],
            txid: wire[1..4].try_into().unwrap(),
            options: Options(&wire[4..])
                .map(|option| {
                    let (code, data) = option.expect("온전한 옵션");
                    (code, data.to_vec())
                })
                .collect(),
        }
    }

    /// `None` when absent or repeated.
    pub(super) fn option(&self, code: u16) -> Option<&[u8]> {
        let mut matching = self.options.iter().filter(|(c, _)| *c == code);
        let value = matching.next()?.1.as_slice();
        matching.next().is_none().then_some(value)
    }
}

/// The reply to the message as it arrives.
pub(super) fn answer(
    message: &Message,
    pool: &mut Lease6Pool,
    cfg: &Dhcp6Config,
) -> Option<Message> {
    let wire = message.encode();
    let request = Request::parse(&wire)?;
    reply::handle(&request, pool, cfg).map(|reply| Message::decode(&reply))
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

pub(super) fn empty_ia_na(iaid: [u8; 4]) -> (u16, Vec<u8>) {
    let mut ia = iaid.to_vec();
    ia.extend_from_slice(&[0; 8]);
    (OPT_IA_NA, ia)
}

pub(super) fn ia_addr_option(address: Ipv6Addr) -> Vec<u8> {
    let mut option = OPT_IA_ADDR.to_be_bytes().to_vec();
    option.extend_from_slice(&24u16.to_be_bytes());
    option.extend_from_slice(&address.octets());
    option.extend_from_slice(&[0; 8]);
    option
}

pub(super) fn ia_na_option(iaid: [u8; 4], address: Ipv6Addr) -> (u16, Vec<u8>) {
    let (code, mut ia) = empty_ia_na(iaid);
    ia.extend_from_slice(&ia_addr_option(address));
    (code, ia)
}

pub(super) fn solicit(duid: &[u8], iaid: [u8; 4]) -> Message {
    Message {
        msg_type: SOLICIT,
        txid: [1, 2, 3],
        options: vec![(OPT_CLIENT_ID, duid.to_vec()), empty_ia_na(iaid)],
    }
}
