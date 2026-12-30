mod access;
mod allocations;
mod ddns;
mod fast_paths;
mod filter;
mod logging;
mod protocol;
#[cfg(unix)]
mod reactor;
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

/// Answers every name authoritatively. The few names it answers otherwise give the shapes of answer
/// the reactor lane must give as the synchronous path does.
fn spawn_parity_authority() -> std::net::SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = base_response(&req);
            resp.header.authoritative = true;
            resp.questions = vec![q.clone()];
            let soa = || {
                ApRecord::new(
                    ApName::root(),
                    60,
                    ApRData::soa(onetdns_proto::Soa {
                        mname: ApName::from_str("ns.").unwrap(),
                        rname: ApName::from_str("hostmaster.").unwrap(),
                        serial: 1,
                        refresh: 3600,
                        retry: 600,
                        expire: 86_400,
                        minimum: 60,
                    }),
                )
            };
            match q.name.to_ascii_lower().as_str() {
                "dead" => continue,

                "alias2" => resp.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::Cname(ApName::from_str("alias.").unwrap()),
                )),
                "nodata" => resp.authorities.push(soa()),
                "nx" => {
                    resp.header.rcode = ResponseCode::NXDomain.0;
                    resp.authorities.push(soa());
                }
                "alias" => resp.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::Cname(ApName::from_str("ok.").unwrap()),
                )),
                "extra" => {
                    resp.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
                    ));

                    resp.answers.push(ApRecord::new(
                        ApName::from_str("bank.").unwrap(),
                        60,
                        ApRData::A(Ipv4Addr::new(198, 51, 100, 66)),
                    ));
                    resp.authorities.push(ApRecord::new(
                        ApName::from_str("unrelated.").unwrap(),
                        60,
                        ApRData::Ns(ApName::from_str("ns.evil.").unwrap()),
                    ));
                    resp.additionals.push(ApRecord::new(
                        ApName::from_str("ns.evil.").unwrap(),
                        60,
                        ApRData::A(Ipv4Addr::new(198, 51, 100, 67)),
                    ));
                }
                "forgedad" => {
                    resp.header.authentic_data = true;
                    resp.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
                    ));
                }
                // One RRset whose records differ in TTL, which RFC 2181 forbids sending on.
                "mixedttl" => {
                    for (ttl, last) in [(300, 7), (60, 8)] {
                        resp.answers.push(ApRecord::new(
                            q.name.clone(),
                            ttl,
                            ApRData::A(Ipv4Addr::new(192, 0, 2, last)),
                        ));
                    }
                }
                _ => resp.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
                )),
            }
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// How the parity server resolves a miss: by recursion from the parity authority, or by forwarding
/// to it.
enum Parity {
    Recurse,
    #[cfg_attr(not(unix), allow(dead_code))]
    Forward,
}

fn parity_server_with(
    authority: std::net::SocketAddr,
    parity: Parity,
    with_lane: bool,
    recorder: Option<onetdns_control::Recorder>,
) -> NativeServer {
    let timeout = std::time::Duration::from_millis(800);
    let (backend, lane) = match parity {
        Parity::Recurse => {
            let recursor = Arc::new(
                onetdns_recurse::Recursor::new(vec![authority], timeout)
                    .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
            );
            let backend = NativeBackend::Recurse {
                recursor: recursor.clone(),
                ns_rpz: None,
                block_ttl: Arc::new(AtomicU32::new(60)),
                local_ttl: Arc::new(AtomicU32::new(60)),
            };
            (backend, LaneResolver::Recurse(recursor))
        }
        Parity::Forward => {
            let forwarder = Arc::new(Forwarder::new(vec![authority], timeout));
            (
                NativeBackend::Forward(forwarder.clone()),
                LaneResolver::Forward(forwarder),
            )
        }
    };
    let layer = crate::cache::CacheLayer::new(Arc::new(backend), 64, 1, 0, 86_400, 0, 86_400)
        .with_recorder(recorder);
    let cache = layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    );
    if with_lane {
        server.with_reactor_lane_runtime(Some(lane), cache)
    } else {
        server
    }
}

fn parity_server_recording(
    authority: std::net::SocketAddr,
    parity: Parity,
    with_lane: bool,
) -> (NativeServer, onetdns_control::Stats) {
    let (recorder, stats) = onetdns_control::channel(
        64,
        64,
        3600,
        onetdns_control::RecorderOpts {
            querylog: true,
            anonymize: None,
            ignored: vec![],
            stats_retention_secs: 3600,
        },
        onetdns_control::PersistOpts::default(),
    );
    let server = parity_server_with(authority, parity, with_lane, Some(recorder.clone()));
    (server.with_recorder(Some(recorder)), stats)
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

/// Keeps what the reactor sends.
#[cfg(unix)]
fn collect(out: &mut Vec<(SocketAddr, Vec<u8>)>) -> impl FnMut(SocketAddr, &[u8]) + '_ {
    |dst, wire| out.push((dst, wire.to_vec()))
}

/// The tokens held: a check takes one and a refund gives it back.
struct CountingLimiter(AtomicUsize);

impl RateLimiter for CountingLimiter {
    fn check(&self, _client: &ClientInfo) -> RateDecision {
        self.0.fetch_add(1, Ordering::Relaxed);
        RateDecision::Permit
    }

    fn refund(&self, _client: &ClientInfo) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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

struct FixedAnswer;

impl Resolver for FixedAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let mut response = base_response(request);
        let name = request.questions.first().unwrap().name.clone();
        response.answers.push(ApRecord::new(
            name,
            300,
            ApRData::A(Ipv4Addr::new(1, 2, 3, 4)),
        ));
        Some(response)
    }
}

fn fixed_answer_cache() -> (Arc<dyn Resolver>, crate::cache::CacheHandle) {
    let layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let handle = layer.handle();
    (Arc::new(layer), handle)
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

fn querylog_recorder() -> (onetdns_control::Recorder, onetdns_control::Stats) {
    onetdns_control::channel(
        64,
        64,
        3600,
        onetdns_control::RecorderOpts {
            querylog: true,
            anonymize: None,
            ignored: vec![],
            stats_retention_secs: 3600,
        },
        onetdns_control::PersistOpts::default(),
    )
}

/// Events are collected on another thread.
fn wait_for_event(stats: &onetdns_control::Stats, name: &str) -> onetdns_control::QueryEvent {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let found = stats
            .recent(8)
            .into_iter()
            .find(|event| event.name.as_ref().map(ApName::to_string).as_deref() == Some(name));
        if let Some(event) = found {
            return event;
        }
        assert!(Instant::now() < deadline, "{name} 의 질의 기록이 없습니다");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn video_names() -> Arc<crate::resolver::layers::TrackedDomains> {
    Arc::new(crate::resolver::layers::TrackedDomains::new(&["video.example".to_string()]).unwrap())
}

fn lan_lease_scope() -> crate::resolver::layers::LeaseNameScope {
    crate::resolver::layers::LeaseNameScope::new(
        "lan",
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    )
    .unwrap()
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
