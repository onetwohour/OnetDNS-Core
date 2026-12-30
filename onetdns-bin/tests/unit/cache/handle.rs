use super::*;
use std::net::Ipv4Addr;
use std::time::Duration;

use onetdns_core::FilterVerdict;
use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode};

use crate::native::ResolveFailure;

impl CacheHandle {
    /// For generation swap tests.
    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cache, &other.cache)
    }

    /// For tests.
    pub(crate) fn wire_entry_for(&self, request: &Message) -> Option<WireEntry> {
        let key = NormalizedRequestKey::from_request(request)?;
        match &*self.cache.find(key.as_slice())? {
            Entry::Wire(wire) | Entry::LocalWire(wire) => Some(wire.clone()),
            Entry::Structured(_) | Entry::NsRule(_) | Entry::LocalWireMarker(_) => None,
        }
    }

    pub(crate) fn remembers_failure(&self, request: &Message) -> bool {
        let key = NormalizedRequestKey::from_request(request).unwrap();
        self.cache.failure(key.as_slice(), request).is_some()
    }

    pub(crate) fn install_local_wire_for_test(&self, request: &Message, wire: WireEntry) -> bool {
        let Some(key) = FlightKey::from_request(request) else {
            return false;
        };
        let entry = Entry::LocalWire(wire);
        let bytes = slot_bytes(key.as_slice(), &entry);
        self.cache
            .write(key.as_slice(), |shard| shard.put(key.clone(), entry, bytes));
        true
    }
}

#[test]
fn stale_wire_promotion_cannot_replace_a_newer_structured_answer() {
    let native = Arc::new(NativeCache::new(16, 1, 0, 86_400, 0, 60));
    let handle = CacheHandle {
        cache: native.clone(),
        positive: true,
    };
    let request = Message::query(
        1,
        Name::from_str("race.example.test").unwrap(),
        RecordType::A,
    );
    let old = Record::new(
        request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    native.put(
        &request,
        ResponseCode::NoError.0,
        std::slice::from_ref(&old),
        &[],
        &[],
        false,
    );
    let request_wire = request.try_encode().unwrap();
    let scanned = crate::cache::wire::scan_query(&request_wire).unwrap();
    let now = Uptime::now();
    let candidate = handle
        .wire_candidate(scanned.key(), now)
        .expect("기존 구조화 응답");

    let new = Record::new(
        request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 2)),
    );
    native.put(
        &request,
        ResponseCode::NoError.0,
        std::slice::from_ref(&new),
        &[],
        &[],
        false,
    );
    let mut old_response = request.clone();
    old_response.header.response = true;
    old_response.header.recursion_available = true;
    old_response.answers.push(old);
    let factory = crate::cache::wire::WireEntryFactory::new(0, 86_400);
    let wire = factory
        .prepare(
            &old_response.try_encode().unwrap(),
            0,
            &[],
            now,
            candidate.lifetime_secs(),
        )
        .unwrap();

    assert!(!handle.promote_wire(handle.epoch(), scanned.key(), &candidate, wire));
    let Message { answers, .. } = native.get(&request).unwrap();
    assert_eq!(answers[0].rdata, new.rdata);
}

#[test]
/// Splitting it into two caches would store everything twice.
fn wire_lookup_uses_filter_generation_without_a_second_lru() {
    let native = Arc::new(NativeCache::new(16, 1, 0, 86_400, 0, 60));
    let handle = CacheHandle {
        cache: native.clone(),
        positive: true,
    };
    let request = Message::query(
        1,
        Name::from_str("generation.example.test").unwrap(),
        RecordType::A,
    );
    let answer = Record::new(
        request.questions[0].name.clone(),
        5,
        RData::A(Ipv4Addr::new(192, 0, 2, 3)),
    );
    native.put(
        &request,
        ResponseCode::NoError.0,
        std::slice::from_ref(&answer),
        &[],
        &[],
        false,
    );
    let request_wire = request.try_encode().unwrap();
    let scanned = crate::cache::wire::scan_query(&request_wire).unwrap();
    let now = Uptime::now();
    let candidate = handle.wire_candidate(scanned.key(), now).unwrap();
    let mut response = request.clone();
    response.header.response = true;
    response.header.recursion_available = true;
    response.answers.push(answer);
    let wire = crate::cache::wire::WireEntryFactory::new(0, 86_400)
        .prepare(
            &response.try_encode().unwrap(),
            7,
            &[],
            now,
            candidate.lifetime_secs(),
        )
        .unwrap();
    assert!(handle.promote_wire(handle.epoch(), scanned.key(), &candidate, wire));

    assert!(handle.wire_get(scanned.key(), 7, now).is_some());
    assert!(handle.wire_get(scanned.key(), 8, now).is_none());
    assert!(
        native.get(&request).is_some(),
        "필터 세대 미스는 일반 응답 항목을 버리면 안 됩니다"
    );
    assert!(handle
        .wire_get(scanned.key(), 7, now + Duration::from_secs(5))
        .is_none());
    assert!(
        native.get(&request).is_none(),
        "만료 항목은 캐시 맵에서 지워야 합니다"
    );
}

#[test]
/// Prefetch and lanes store after resolving, and wire promotion happens after the response is
/// sent; an answer stored after a clear in between was built from the old config. The promotion
/// candidate may itself be new after the clear, so an unchanged candidate does not block it.
fn writes_that_started_before_a_clear_do_not_land_after_it() {
    let native = Arc::new(NativeCache::new(16, 1, 0, 86_400, 0, 60));
    let handle = CacheHandle {
        cache: native.clone(),
        positive: true,
    };
    let request = Message::query(
        1,
        Name::from_str("epoch.example.test").unwrap(),
        RecordType::A,
    );
    let mut stale = request.clone();
    stale.header.response = true;
    stale.header.recursion_available = true;
    stale.answers.push(Record::new(
        request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));

    let before = handle.epoch();
    handle.clear();

    let mut outcome = ResolveOutcome::Response(stale.clone());
    handle.lane_store(Some(before), &request, &mut outcome);
    assert!(
        native.get(&request).is_none(),
        "비우기 전에 시작한 답이 담겼습니다"
    );
    handle.lane_store(Some(before), &request, &mut FAILED.clone());
    assert!(
        !handle.remembers_failure(&request),
        "비우기 전에 시작한 실패가 기억됐습니다"
    );

    let fresh = Record::new(
        request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 2)),
    );
    let mut outcome = ResolveOutcome::Response(Message {
        answers: vec![fresh.clone()],
        ..stale.clone()
    });
    handle.lane_store(Some(handle.epoch()), &request, &mut outcome);
    let request_wire = request.try_encode().unwrap();
    let scanned = crate::cache::wire::scan_query(&request_wire).unwrap();
    let now = Uptime::now();
    let candidate = handle
        .wire_candidate(scanned.key(), now)
        .expect("비운 뒤에 담긴 답");
    let wire = crate::cache::wire::WireEntryFactory::new(0, 86_400)
        .prepare(
            &stale.try_encode().unwrap(),
            0,
            &[],
            now,
            candidate.lifetime_secs(),
        )
        .unwrap();
    assert!(
        !handle.promote_wire(before, scanned.key(), &candidate, wire),
        "비우기 전에 만든 바이트가 비운 뒤의 답을 덮었습니다"
    );
    let Message { answers, .. } = native.get(&request).unwrap();
    assert_eq!(answers[0].rdata, fresh.rdata);

    handle.lane_store(Some(handle.epoch()), &request, &mut FAILED.clone());
    assert!(
        handle.remembers_failure(&request),
        "지금 세대로 시작한 실패는 기억돼야 합니다"
    );
}

#[test]
fn promoted_wire_answers_age_on_the_structured_path() {
    let native = Arc::new(NativeCache::new(16, 1, 0, 86_400, 0, 60));
    let handle = CacheHandle {
        cache: native.clone(),
        positive: true,
    };
    let request = Message::query(
        1,
        Name::from_str("aging.example.test").unwrap(),
        RecordType::A,
    );
    let answer = Record::new(
        request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 4)),
    );
    native.put(&request, 0, std::slice::from_ref(&answer), &[], &[], false);
    let request_wire = request.try_encode().unwrap();
    let scanned = crate::cache::wire::scan_query(&request_wire).unwrap();
    let now = Uptime::now();
    let candidate = handle.wire_candidate(scanned.key(), now).unwrap();
    let mut response = request.clone();
    response.header.response = true;
    response.header.recursion_available = true;
    response.answers.push(answer);
    let inserted = now - Duration::from_secs(30);
    let wire = crate::cache::wire::WireEntryFactory::new(0, 86_400)
        .prepare(
            &response.try_encode().unwrap(),
            7,
            &[],
            inserted,
            candidate.lifetime_secs(),
        )
        .unwrap();
    assert!(handle.promote_wire(handle.epoch(), scanned.key(), &candidate, wire));

    let Message { answers, .. } = native.get(&request).unwrap();
    assert!(
        answers[0].ttl <= 270,
        "승격한 바이트도 지난 시간만큼 TTL을 줄여야 합니다: {answers:?}"
    );
}

#[test]
/// The lanes send the answer they store, so the client that asked first gets the caps too.
fn a_stored_answer_goes_out_with_the_ttls_it_is_kept_with() {
    let request = Message::query(
        1,
        Name::from_str("capped.example.test").unwrap(),
        RecordType::A,
    );
    for (positive, joined, expected) in [
        (true, false, (60, true)),
        (true, true, (60, false)),
        (false, false, (300, false)),
        (false, true, (300, false)),
    ] {
        let native = Arc::new(NativeCache::new(16, 1, 0, 60, 0, 60));
        let handle = CacheHandle {
            cache: native.clone(),
            positive,
        };
        let epoch = (!joined).then(|| handle.epoch());
        let mut outcome = ResolveOutcome::Response(answered(&request));
        handle.lane_store(epoch, &request, &mut outcome);
        let (answer, _) = outcome.answer_mut().unwrap();
        assert_eq!(
            (answer.answers[0].ttl, native.get(&request).is_some()),
            expected,
            "답을 담는 캐시 {positive}, 합쳐진 질의 {joined}"
        );
    }
}

#[test]
/// An answer ends the run of failures, as in the cache layer; kept, the run would make the next
/// failure wait twice as long.
fn a_stored_answer_ends_the_run_of_failures() {
    let request = Message::query(
        1,
        Name::from_str("recovered.example.test").unwrap(),
        RecordType::A,
    );
    for positive in [true, false] {
        let native = Arc::new(NativeCache::new(16, 1, 0, 60, 0, 60));
        let handle = CacheHandle {
            cache: native,
            positive,
        };
        let epoch = Some(handle.epoch());
        handle.lane_store(epoch, &request, &mut FAILED.clone());
        assert!(handle.remembers_failure(&request));
        let mut outcome = ResolveOutcome::Response(answered(&request));
        handle.lane_store(epoch, &request, &mut outcome);
        assert!(
            !handle.remembers_failure(&request),
            "답을 받고도 실패 기록을 남겼습니다 (positive={positive})"
        );
    }
}

const FAILED: ResolveOutcome = ResolveOutcome::Failure(ResolveFailure::TransportExhausted);

fn answered(request: &Message) -> Message {
    let mut response = request.clone();
    response.header.response = true;
    response.answers.push(Record::new(
        request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 80)),
    ));
    response
}

#[test]
/// Only the response policy may hand the answer out, and only with the rule.
fn a_nameserver_rule_stays_with_its_answer_and_keeps_it_off_the_wire_path() {
    let handle = CacheHandle {
        cache: Arc::new(NativeCache::new(16, 1, 0, 86_400, 0, 60)),
        positive: true,
    };
    let request = Message::query(
        1,
        Name::from_str("ruled.example.test").unwrap(),
        RecordType::A,
    );
    let mut outcome = ResolveOutcome::NsRule(answered(&request), FilterVerdict::Drop);
    handle.lane_store(Some(handle.epoch()), &request, &mut outcome);

    let request_wire = request.try_encode().unwrap();
    let scanned = crate::cache::wire::scan_query(&request_wire).unwrap();
    assert!(
        handle
            .wire_candidate(scanned.key(), Uptime::now())
            .is_none(),
        "규칙이 붙은 답은 wire 항목으로 승격되면 안 됩니다"
    );
    assert!(
        matches!(
            handle.lane_answer(&request),
            Some(ResolveOutcome::NsRule(answer, FilterVerdict::Drop)) if answer.answers.len() == 1
        ),
        "캐시 적중은 답과 함께 규칙을 돌려줘야 합니다"
    );
}
