mod access;
mod allocations;
mod ddns;
mod fast_paths;
mod filter;
mod logging;
mod protocol;
mod reload;
mod transfer;
mod upstream;
mod wire_limit;
mod zones;

use super::*;
use crate::native::response::base_response;
use onetdns_core::{BlockResponse, MutexExt, RateDecision, RewriteTarget};
use onetdns_filter::BlockEngine;
use onetdns_proto::{DnsClass, Edns, RData as ApRData, RecordType, ResponseCode};
use onetdns_runtime::{Handler, RequestCtx, Transport as RtTransport};
use onetdns_security::IpAcl;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use testing::*;

impl NativeFeatureSwap {
    /// Returns the count since the last call and resets it.
    fn take_test_loads(&self) -> usize {
        self.test_loads.swap(0, Ordering::Relaxed)
    }
}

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

/// A stream transport for tests: encodes each response whole and keeps the last. It takes the
/// first `room` responses and fails on the next.
struct Stream {
    wire: Vec<u8>,
    /// Responses the handler tried to send.
    offered: usize,
    room: usize,
}

impl Stream {
    fn open() -> Self {
        Self::taking(usize::MAX)
    }

    fn taking(room: usize) -> Self {
        Stream {
            wire: Vec::new(),
            offered: 0,
            room,
        }
    }
}

impl onetdns_runtime::Transmit for Stream {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        self.offered += 1;
        if self.offered > self.room {
            return None;
        }
        self.wire = response.try_encode().ok()?;
        Some(&self.wire)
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
    NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![upstream],
            Duration::from_secs(2),
        ))),
        60,
    )
}

fn record_keys(records: &[ApRecord]) -> Vec<String> {
    let mut keys: Vec<String> = records
        .iter()
        .filter(|record| record.rtype != ApRt::OPT)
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
