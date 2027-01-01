mod access;
mod allocations;
mod ddns;
mod fast_paths;
mod filter;
mod logging;
mod net;
mod protocol;
mod reload;
mod renewal;
mod transfer;
mod upstream;
mod wire_limit;
mod zones;

use super::*;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_core::test_alloc::Counting;
use onetdns_core::test_sockets::upstream_answering;
use onetdns_core::{BlockResponse, ClientInfo, IpNet, RateDecision, RewriteTarget};
use onetdns_filter::BlockEngine;
use onetdns_forward::Forwarder;
use onetdns_proto::{DnsClass, Edns, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::base_response;
use onetdns_resolver::backend::Base;
use onetdns_resolver::chain::Chain;
use onetdns_resolver::testing::{routed, ClientRoute, Resolver};
use onetdns_runtime::{Handler, RequestCtx, Transport as RtTransport};
use onetdns_security::IpAcl;
use testing::*;

#[global_allocator]
static ALLOCATOR: Counting<std::alloc::System> = Counting(std::alloc::System);

impl NativeServer {
    fn with_ddns(self, allow: Vec<IpNet>, tsig_required: bool) -> Self {
        self.edit_authority(|a| {
            a.update_allow = onetdns_core::NetIndex::new(&allow);
            a.update_tsig_required = tsig_required;
        });
        self
    }
}

struct FailBackend;

impl Resolver for FailBackend {
    fn resolve(&self, _req: &Message) -> Option<Message> {
        None
    }
}

struct FixedRcode(u16);

impl Resolver for FixedRcode {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let mut response = base_response(request);
        response.header.rcode = self.0;
        Some(response)
    }
}

fn server_with_upstream(upstream: SocketAddr) -> NativeServer {
    NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Base::from(Forwarder::new(vec![upstream], Duration::from_secs(2))),
        60,
    )
}

fn record_keys(records: &[Record]) -> Vec<String> {
    let mut keys: Vec<String> = records
        .iter()
        .filter(|record| record.rtype != RecordType::OPT)
        .map(|record| {
            format!(
                "{}|{:?}|{:?}",
                record.name.to_ascii_lower(),
                record.rtype,
                record.rdata
            )
        })
        .collect();
    keys.sort();
    keys
}
