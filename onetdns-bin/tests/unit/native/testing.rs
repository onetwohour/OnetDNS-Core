//! Servers, queries and zones that the tests of several modules share.

use super::*;
use crate::native::response::base_response;
use onetdns_core::BlockResponse;
use onetdns_filter::BlockEngine;
use onetdns_proto::{RData as ApRData, RecordType, ResponseCode};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};
use onetdns_security::IpAcl;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

pub(super) fn mock_upstream() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Ok(req) = Message::parse(&buf[..n]) {
                let mut m = base_response(&req);
                m.header.rcode = ResponseCode::NoError.0;
                if let Some(q) = req.questions.first() {
                    m.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(7, 7, 7, 7)),
                    ));
                }
                let _ = sock.send_to(&m.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

pub(super) fn server(block_list: &str) -> NativeServer {
    server_with_chain(block_list, |base| base)
}

/// Includes the local-only cut that sits right before the upstream, as in real assembly; without it
/// the test would measure something else.
pub(super) fn server_with_chain(
    block_list: &str,
    wrap: impl FnOnce(Arc<dyn Resolver>) -> Arc<dyn Resolver>,
) -> NativeServer {
    let engine = onetdns_filter::build_from_str(block_list, "", BlockResponse::NxDomain);
    let base: Arc<dyn Resolver> = Arc::new(NativeBackend::forward(Forwarder::new(
        vec![mock_upstream()],
        Duration::from_secs(2),
    )));
    NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        wrap(base),
        60,
    )
    .with_features(recursive())
}

/// The features of a server that resolves names outside its zones.
pub(super) fn recursive() -> NativeFeatures {
    NativeFeatures {
        recursion_offered: true,
        ..NativeFeatures::default()
    }
}

impl NativeServer {
    pub(super) fn with_notify_secondaries(
        mut self,
        secondaries: Vec<(ApName, std::net::IpAddr, Option<ApName>)>,
        kick: Arc<NotifyKick>,
    ) -> Self {
        self.edit_authority(|a| a.notify = NotifySources::new(secondaries, []));
        self.notify_kick = kick;
        self
    }

    /// When required, unsigned requests are rejected.
    pub(super) fn with_tsig(
        self,
        keys: Vec<onetdns_dnssec::tsig::TsigKey>,
        required: bool,
    ) -> Self {
        self.edit_authority(|a| {
            a.tsig_keys = keys.into_iter().collect();
            a.xfr_tsig_required = required;
        });
        self
    }
}

pub(super) fn update_features(server: &NativeServer, update: impl FnOnce(&mut NativeFeatures)) {
    let mut features = (*server.features.load()).clone();
    update(&mut features);
    server.features.store(Arc::new(features));
}

pub(super) fn shared_filter(filter: SnapshotCell<BlockEngine>) -> Arc<SharedFilter> {
    Arc::new(SharedFilter::new(filter.load_full()))
}

pub(super) fn ctx<'a>() -> RequestCtx<'a> {
    RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    }
}

pub(super) fn q(name: &str) -> Message {
    Message::query(0x1234, ApName::from_str(name).unwrap(), RecordType::A)
}

pub(super) fn negative_soa_ttl(message: &Message) -> u32 {
    message
        .authorities
        .iter()
        .find(|record| record.rtype == RecordType::SOA)
        .expect("합성 부정 응답 SOA")
        .ttl
}

pub(super) struct ShapedAnswer;

impl Resolver for ShapedAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let q = request.questions.first()?;
        let mut response = base_response(request);
        match q.name.to_ascii_lower().as_str() {
            "nodata.example" => response.authorities.push(ApRecord::new(
                ApName::from_str("example.").unwrap(),
                60,
                ApRData::soa(onetdns_proto::Soa {
                    mname: ApName::from_str("ns.example.").unwrap(),
                    rname: ApName::from_str("hostmaster.example.").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86_400,
                    minimum: 60,
                }),
            )),
            "multi.example" => {
                for last in [10u8, 11, 12] {
                    response.answers.push(ApRecord::new(
                        q.name.clone(),
                        60,
                        ApRData::A(Ipv4Addr::new(192, 0, 2, last)),
                    ));
                }
            }
            "alias.example" => {
                let target = ApName::from_str("target.example.").unwrap();
                response.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::Cname(target.clone()),
                ));
                response.answers.push(ApRecord::new(
                    target,
                    60,
                    ApRData::A(Ipv4Addr::new(192, 0, 2, 20)),
                ));
            }
            _ => response.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::A(Ipv4Addr::new(192, 0, 2, 1)),
            )),
        }
        Some(response)
    }
}

pub(super) fn shaped_server(with_wire: bool) -> NativeServer {
    let layer = crate::cache::CacheLayer::new(Arc::new(ShapedAnswer), 64, 1, 0, 86_400, 0, 86_400);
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
    if with_wire {
        server.with_wire_fast_path(Some((
            crate::cache::wire::WireEntryFactory::new(0, 86_400),
            cache,
        )))
    } else {
        server
    }
}

pub(super) fn big_zone_store(n: usize) -> Arc<SnapshotCell<onetdns_authority::ZoneStore>> {
    let mut zone_text = String::from(
        "$ORIGIN big.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n",
    );
    for i in 0..n {
        zone_text.push_str(&format!(
            "host-{i:05}-with-a-rather-long-owner-label IN A 10.{}.{}.{}\n",
            (i >> 16) & 0xff,
            (i >> 8) & 0xff,
            i & 0xff
        ));
    }
    let zone = onetdns_authority::parse_zone(&zone_text, "big.test").unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    Arc::new(SnapshotCell::new(Arc::new(zs)))
}
