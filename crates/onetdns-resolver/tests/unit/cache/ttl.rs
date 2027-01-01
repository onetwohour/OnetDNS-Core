use super::*;
use std::time::Instant;

use crate::cache::testing::{rec, rrsig};

#[test]
fn authenticated_cache_requires_matching_received_ttl_bounds() {
    let answer = rec("www.example.test", 3600);
    let mut signature = rrsig("www.example.test", RecordType::A, 3600, 3600);
    signature.ttl = 2;

    assert_eq!(
        dnssec_ttl_cap(&[answer, signature], &[], &[]),
        Some(2),
        "RFC 4035의 수신 RRSIG TTL도 인증 캐시 수명을 제한해야 함"
    );

    let short_answer = rec("www.example.test", 1);
    let signature = rrsig("www.example.test", RecordType::A, 3600, 3600);
    assert_eq!(
        dnssec_ttl_cap(&[short_answer, signature], &[], &[]),
        Some(1),
        "수신한 covered RRset TTL도 인증 캐시 수명을 제한해야 함"
    );

    let answer = rec("www.example.test", 3600);
    let orphan_signature = rrsig("attacker.test", RecordType::A, 3600, 3600);
    assert_eq!(
        dnssec_ttl_cap(&[answer, orphan_signature], &[], &[]),
        None,
        "무관한 RRSIG로 AD 응답 캐시 수명을 만들면 안 됨"
    );
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_dnssec_ttl_cap_typical_response() {
    let mut records = Vec::with_capacity(8);
    for name in [
        "a.example.test",
        "b.example.test",
        "c.example.test",
        "d.example.test",
    ] {
        records.push(rec(name, 3600));
        records.push(rrsig(name, RecordType::A, 3600, 3600));
    }

    const CALLS: u32 = 1_000_000;
    let started = Instant::now();
    for _ in 0..CALLS {
        std::hint::black_box(dnssec_ttl_cap(&records, &[], &[]));
    }
    let elapsed = started.elapsed();
    println!(
        "dnssec-ttl-cap-8-records: {:.1} ns/call ({CALLS} calls in {elapsed:?})",
        elapsed.as_nanos() as f64 / f64::from(CALLS)
    );
}

#[test]
fn a_failure_that_keeps_coming_back_is_remembered_for_five_minutes() {
    let mut ttl = failure_ttl(None);
    for _ in 0..u8::MAX {
        ttl = failure_ttl(Some(ttl));
    }
    assert_eq!(
        ttl, FAILURE_CACHE_MAX_TTL,
        "되풀이되는 실패를 RFC 9520 의 상한인 5분 동안 기억해야 합니다"
    );
}
