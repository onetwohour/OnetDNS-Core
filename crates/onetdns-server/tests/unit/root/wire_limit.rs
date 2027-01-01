use super::*;

use onetdns_proto::Name;
use onetdns_runtime::Now;

fn counted_server(block_list: &str, limiter: &Arc<CountingLimiter>) -> NativeServer {
    let engine = onetdns_filter::build_from_str(block_list, "", BlockResponse::NxDomain);
    let backend = fixed_answer_cache();
    NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(engine)),
        backend,
        60,
    )
    .limited_by(vec![limiter.clone()])
}

fn local_within(
    server: &NativeServer,
    query: &[u8],
    limit: usize,
) -> (WireDisposition, onetdns_proto::Writer) {
    let mut out = onetdns_proto::Writer::with_limit(limit);
    let disposition = server.handle_wire(query, &ctx(), &mut out, Now::read());
    (disposition, out)
}

fn charged_within(
    server: &NativeServer,
    limiter: &CountingLimiter,
    query: &[u8],
    limit: usize,
) -> usize {
    limiter.0.store(0, Ordering::Relaxed);
    let mut out = onetdns_proto::Writer::with_limit(limit);
    server.answer_packet(query, &ctx(), &mut out, Now::read());
    limiter.0.load(Ordering::Relaxed)
}

fn rcode_within(server: &NativeServer, query: &[u8], limit: usize) -> u16 {
    let mut out = onetdns_proto::Writer::with_limit(limit);
    server.answer_packet(query, &ctx(), &mut out, Now::read());
    Message::parse(&out.buf).unwrap().header.rcode
}

#[test]
fn a_rewritten_query_is_charged_once() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let server = counted_server("||rewritten.example^$dnsrewrite=ok.example", &limiter);
    let query = q("rewritten.example").try_encode().unwrap();
    let (disposition, _) = local_within(&server, &query, 1232);
    assert_eq!(disposition, WireDisposition::Fallback);
    assert_eq!(charged_within(&server, &limiter, &query, 1232), 1);
}

#[test]
fn a_wire_hit_over_the_writer_limit_goes_the_structured_way() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let server = counted_server("", &limiter);
    let query = Message::query(0x0303, Name::from_str("ok.example").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    let mut stored = onetdns_proto::Writer::with_limit(1232);
    server.answer_packet(&query, &ctx(), &mut stored, Now::read());
    let full = stored.buf.len();

    let (disposition, _) = local_within(&server, &query, full - 1);
    assert_eq!(disposition, WireDisposition::Fallback);
    assert_eq!(charged_within(&server, &limiter, &query, full - 1), 1);
    let (disposition, out) = local_within(&server, &query, full);
    assert_eq!(disposition, WireDisposition::Respond);
    assert_eq!(out.buf.len(), full);
}

#[test]
fn a_wire_block_answer_over_the_writer_limit_goes_the_structured_way() {
    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let server = counted_server("||blocked.example^", &limiter);
    let query = Message::query(
        0x0404,
        Name::from_str("blocked.example").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    let (disposition, full) = local_within(&server, &query, 1232);
    assert_eq!(disposition, WireDisposition::Respond);
    let full = full.buf.len();

    let (disposition, out) = local_within(&server, &query, full - 1);
    assert_eq!(disposition, WireDisposition::Fallback);
    assert!(out.buf.is_empty(), "넘기는 차단 응답이 버퍼에 남았습니다");
    assert_eq!(charged_within(&server, &limiter, &query, full - 1), 1);
    let blocked = rcode_within(&server, &query, full - 1);
    assert_eq!(blocked, ResponseCode::NXDomain.0);
    let (disposition, out) = local_within(&server, &query, full);
    assert_eq!(disposition, WireDisposition::Respond);
    assert_eq!(out.buf.len(), full);
}

#[test]
fn a_throttled_answer_over_the_writer_limit_goes_the_structured_way() {
    let server = counted_server("", &Arc::default());
    server.set_limiters(vec![Arc::new(AlwaysThrottle)]);
    let mut query = q("ok.example");
    let edns = onetdns_proto::Edns::default().try_to_record();
    query.additionals.push(edns.unwrap());
    let query = query.try_encode().unwrap();
    let (_, whole) = local_within(&server, &query, 1232);
    let full = whole.buf.len();
    let (disposition, out) = local_within(&server, &query, full - 1);
    assert_eq!(disposition, WireDisposition::Fallback);
    assert!(out.buf.is_empty(), "넘기는 거절 응답이 버퍼에 남았습니다");
    let throttled = rcode_within(&server, &query, full - 1);
    assert_eq!(throttled, ResponseCode::ServFail.0);
    let (disposition, out) = local_within(&server, &query, full);
    assert_eq!(disposition, WireDisposition::Respond);
    let refused = Message::parse(&out.buf).unwrap();
    assert_eq!(refused.header.rcode, ResponseCode::ServFail.0);
}
