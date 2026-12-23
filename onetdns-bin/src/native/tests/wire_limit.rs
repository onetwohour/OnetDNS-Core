//! Wire answers against the writer's limit, which DNSCrypt sets from its query packet. One that
//! does not fit goes the structured way, which truncates it and charges the rate limiters there.

use super::*;
use onetdns_runtime::{Now, WireDisposition};

/// A server answering every name with one A record, with the wire path on and `limiter` counting.
fn counted_server(block_list: &str, limiter: &Arc<CountingLimiter>) -> NativeServer {
    let engine = onetdns_filter::build_from_str(block_list, "", BlockResponse::NxDomain);
    let (backend, cache) = fixed_answer_cache();
    NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![limiter.clone()],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )))
}

/// What the local wire path makes of `query` within `limit` bytes, and the limiter charge it took.
fn local_within(
    server: &NativeServer,
    limiter: &CountingLimiter,
    query: &[u8],
    limit: usize,
) -> (WireDisposition, onetdns_proto::Writer, usize) {
    limiter.0.store(0, Ordering::Relaxed);
    let mut out = onetdns_proto::Writer::with_limit(limit);
    let disposition = server.handle_udp_wire_local(query, &ctx(), &mut out, Now::read());
    (disposition, out, limiter.0.load(Ordering::Relaxed))
}

#[test]
fn a_wire_hit_over_the_writer_limit_goes_the_structured_way() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let server = counted_server("", &limiter);
    let query = Message::query(0x0303, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut stored = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_udp_wire(&query, &ctx(), &mut stored, Now::read()),
        WireDisposition::Respond
    );
    let full = stored.buf.len();

    let (disposition, _, charged) = local_within(&server, &limiter, &query, full - 1);
    assert_eq!(disposition, WireDisposition::Fallback);
    assert_eq!(charged, 0, "넘기는 적중이 속도 제한 토큰을 썼습니다");
    let (disposition, out, _) = local_within(&server, &limiter, &query, full);
    assert_eq!(disposition, WireDisposition::Respond);
    assert_eq!(out.buf.len(), full);
}

#[test]
fn a_wire_block_answer_over_the_writer_limit_goes_the_structured_way() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let server = counted_server("||blocked.example^", &limiter);
    let query = Message::query(
        0x0404,
        ApName::from_str("blocked.example").unwrap(),
        ApRt::A,
    )
    .try_encode()
    .unwrap();
    let (disposition, full, _) = local_within(&server, &limiter, &query, 1232);
    assert_eq!(disposition, WireDisposition::Respond);
    let full = full.buf.len();

    let (disposition, out, charged) = local_within(&server, &limiter, &query, full - 1);
    assert_eq!(disposition, WireDisposition::Fallback);
    assert!(out.buf.is_empty(), "넘기는 차단 응답이 버퍼에 남았습니다");
    assert_eq!(charged, 0, "넘기는 차단 응답이 속도 제한 토큰을 썼습니다");
    let (disposition, out, _) = local_within(&server, &limiter, &query, full);
    assert_eq!(disposition, WireDisposition::Respond);
    assert_eq!(out.buf.len(), full);
}
