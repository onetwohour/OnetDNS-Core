use super::*;
use onetdns_proto::{Name, RData};

use crate::cache::testing::{rec, rrsig, soa};

impl NativeCache {
    pub(crate) fn len(&self) -> usize {
        self.table.len()
    }
}

/// Moves the stored answer for `request` `secs` seconds into the past.
fn backdate(cache: &NativeCache, request: &Message, secs: u64) {
    let key = CacheKey::from_request(request).unwrap();
    // The read ends before the write, which may wait for every read, this thread's included.
    let entry = {
        let found = cache.find(key.as_slice()).unwrap();
        let Entry::Structured(stored) = &*found else {
            panic!("직접 삽입한 응답은 구조화 항목이어야 합니다");
        };
        Entry::Structured(Arc::new(StructuredEntry {
            answers: stored.answers.clone(),
            authorities: stored.authorities.clone(),
            additionals: stored.additionals.clone(),
            inserted: Uptime::now() - Duration::from_secs(secs),
            lifetime_secs: stored.lifetime_secs,
            rcode: stored.rcode,
            authentic: stored.authentic,
        }))
    };
    let bytes = slot_bytes(key.as_slice(), &entry);
    cache.write(key.as_slice(), |shard| shard.put(key.clone(), entry, bytes));
}

#[test]
/// An authority can answer with thousands of records. Counted as one entry each, a few thousand such
/// answers held gigabytes.
fn answers_of_thousands_of_records_cannot_grow_the_cache_past_its_budget() {
    let query =
        |id: u16, name: &str| Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
    let cache = NativeCache::new(64, 1, 0, 86400, 0, 60);
    let kept = query(1, "kept.weight.test");
    cache.put(&kept, 0, &[rec("kept.weight.test", 300)], &[], &[], false);

    for index in 0..20u16 {
        let name = format!("huge-{index}.weight.test");
        let records = vec![rec(&name, 300); 4_000];
        cache.put(&query(index, &name), 0, &records, &[], &[], false);
    }
    let modest = query(2, "modest.weight.test");
    let records = vec![rec("modest.weight.test", 300); 40];
    cache.put(&modest, 0, &records, &[], &[], false);

    let held: usize = cache.table.charged()[0].iter().sum();
    assert!(
        held <= 64 * ENTRY_ALLOWANCE,
        "캐시가 예산 {}바이트를 넘어 {held}바이트를 담았습니다",
        64 * ENTRY_ALLOWANCE
    );
    assert!(
        cache.get(&kept).is_some(),
        "큰 응답이 작은 응답을 밀어냈습니다"
    );
    assert!(
        cache.get(&modest).is_some(),
        "small 큐의 몫 안에 드는 응답까지 거절했습니다"
    );
}

#[test]
/// A tenth of a one-entry shard's budget is less than any answer weighs.
fn a_cache_of_one_entry_still_holds_an_answer() {
    let cache = NativeCache::new(1, 16, 0, 86400, 0, 60);
    let request = Message::query(1, Name::from_str("one.weight.test").unwrap(), RecordType::A);
    cache.put(&request, 0, &[rec("one.weight.test", 300)], &[], &[], false);
    assert!(
        cache.get(&request).is_some(),
        "항목이 하나뿐인 캐시가 응답을 담지 못했습니다"
    );
}

#[test]
fn positive_hit_decrements_ttl() {
    let c = NativeCache::new(1024, 16, 0, 86400, 0, 60);
    let name = Name::from_str("example.com").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 0, &[rec("example.com", 100)], &[], &[], false);
    let Message {
        header, answers, ..
    } = c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .expect("적중");
    assert_eq!(header.rcode, 0);
    assert_eq!(answers.len(), 1);
    assert!(answers[0].ttl <= 100 && answers[0].ttl >= 1);
}

#[test]
/// Exceeding it would use more memory than configured.
fn shard_count_and_total_entries_never_exceed_configured_capacity() {
    fn fill(cache: &NativeCache, count: usize) {
        for index in 0..count {
            let name = format!("entry-{index}.capacity.test");
            let request =
                Message::query(index as u16, Name::from_str(&name).unwrap(), RecordType::A);
            cache.put(&request, 0, &[rec(&name, 300)], &[], &[], false);
        }
    }

    let tiny = NativeCache::new(3, 16, 0, 86400, 0, 60);
    assert_eq!(
        tiny.table.shard_count(),
        2,
        "shards must shrink below capacity"
    );
    fill(&tiny, 1_000);
    assert!(
        tiny.len() <= 3,
        "actual entries exceeded configured capacity"
    );

    let uneven = NativeCache::new(17, 16, 0, 86400, 0, 60);
    assert_eq!(uneven.table.shard_count(), 16);
    fill(&uneven, 2_000);
    assert!(
        uneven.len() <= 17,
        "remainder distribution exceeded capacity"
    );
}

#[test]
fn negative_cached() {
    let c = NativeCache::new(1024, 16, 0, 86400, 0, 60);
    let name = Name::from_str("nx.test").unwrap();
    let authority = vec![soa("nx.test", 60, 60)];
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 3, &[], &authority, &[], false);
    let Message {
        header,
        answers,
        authorities,
        ..
    } = c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .expect("음성 적중");
    assert_eq!(header.rcode, 3);
    assert!(answers.is_empty());
    assert_eq!(authorities.len(), 1, "음성 SOA 보존");
}

#[test]
fn authenticated_cache_is_capped_by_rrsig_expiration() {
    let cache = NativeCache::new(16, 1, 60, 86_400, 0, 60);
    let request = Message::query(
        1,
        Name::from_str("www.example.test").unwrap(),
        RecordType::A,
    );
    let answer = rec("www.example.test", 3600);

    cache.put(
        &request,
        ResponseCode::NoError.0,
        std::slice::from_ref(&answer),
        &[],
        &[],
        true,
    );
    assert!(
        cache.get(&request).is_none(),
        "서명 증거 없는 AD 응답은 캐시하지 않음"
    );

    let signature = rrsig("www.example.test", RecordType::A, 3600, 5);
    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[answer, signature],
        &[rec("ns.example.test", 3600)],
        &[rec("glue.example.test", 3600)],
        true,
    );
    let Message {
        header,
        answers,
        authorities,
        additionals,
        ..
    } = cache.get(&request).expect("서명 AD 응답 캐시");
    assert!(header.authentic_data);
    let records: Vec<_> = answers
        .iter()
        .chain(&authorities)
        .chain(&additionals)
        .collect();
    assert!(
        records.iter().all(|record| record.ttl <= 5),
        "min_ttl도 RRSIG 만료를 연장하면 안 됨: {records:?}"
    );
}

#[test]
/// Without AD, the operator's TTL floor still does not extend past the RRSIG lifetime.
fn unauthenticated_signed_cache_is_capped_by_rrsig_expiration() {
    let cache = NativeCache::new(16, 1, 120, 86_400, 0, 60);
    let request = Message::query(
        1,
        Name::from_str("www.example.test").unwrap(),
        RecordType::A,
    );
    let answer = rec("www.example.test", 3600);
    let signature = rrsig("www.example.test", RecordType::A, 3600, 5);

    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[answer, signature],
        &[],
        &[],
        false,
    );

    let Message {
        header, answers, ..
    } = cache.get(&request).expect("AD=0 서명 응답 캐시");
    assert!(!header.authentic_data);
    assert!(
        answers.iter().all(|record| record.ttl <= 5),
        "min_ttl이 AD=0 RRSIG 수명을 연장하면 안 됨: {answers:?}"
    );
}

#[test]
/// The covered RRset is not in the envelope, so what the signature covers cannot be bound.
/// Without AD it is stored under the RRSIG's own caps; with AD it is not stored, so a trimmed
/// response cannot set the lifetime.
fn direct_rrsig_query_is_cacheable_only_when_not_authenticated() {
    let cache = NativeCache::new(16, 1, 120, 86_400, 0, 60);
    let request = Message::query(
        1,
        Name::from_str("www.example.test").unwrap(),
        RecordType::RRSIG,
    );
    let signature = rrsig("www.example.test", RecordType::A, 3600, 5);

    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[signature.clone()],
        &[],
        &[],
        false,
    );

    let Message { answers, .. } = cache.get(&request).expect("직접 RRSIG 응답 캐시");
    assert_eq!(answers.len(), 1);
    assert!(answers[0].ttl <= 5, "RRSIG 자체 수명 상한: {answers:?}");

    cache.clear();
    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[signature],
        &[],
        &[],
        true,
    );
    assert!(
        cache.get(&request).is_none(),
        "AD=1은 covered RRset이 없으면 담지 않습니다"
    );
}

#[test]
fn servfail_not_cached() {
    let c = NativeCache::new(1024, 16, 0, 86400, 0, 60);
    let name = Name::from_str("sf.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 2, &[rec("sf.test", 100)], &[], &[], false);
    assert!(c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .is_none());
}

#[test]
fn failures_are_remembered_for_as_many_questions_as_answers() {
    const CAPACITY: usize = 10_000;
    let cache = NativeCache::new(CAPACITY, 1, 0, 1, 0, 1);
    // Half, so that no shard overflows from keys hashing unevenly.
    let requests: Vec<_> = (0..CAPACITY / 2)
        .map(|i| {
            let name = Name::from_str(&format!("n{i}.failure.test")).unwrap();
            Message::query(1, name, RecordType::A)
        })
        .collect();
    for request in &requests {
        let key = FailureKey::from_request(request).unwrap();
        cache.remember_failure(cache.epoch(), key);
    }
    let remembered = requests
        .iter()
        .filter(|request| {
            let key = FailureKey::from_request(request).unwrap();
            cache.failure(key.as_slice(), request).is_some()
        })
        .count();
    assert_eq!(
        remembered,
        requests.len(),
        "응답 캐시 용량 안의 실패를 잊었습니다"
    );
}

#[test]
/// Queries joined on one try each report its failure; counting each would double the wait as many
/// times.
fn a_failure_reported_while_remembered_is_not_a_repeat() {
    let cache = NativeCache::new(64, 1, 0, 1, 0, 1);
    let request = Message::query(9, Name::from_str("joined.test").unwrap(), RecordType::A);
    let key = FailureKey::from_request(&request).unwrap();
    for _ in 0..7 {
        cache.remember_failure(cache.epoch(), key.clone());
    }
    let mut failures = cache.failures.lock(key.as_slice());
    let entry = failures.get_mut(&key).unwrap();
    assert_eq!(entry.ttl, FAILURE_CACHE_MIN_TTL);
    assert!(entry.expiry <= Uptime::now() + FAILURE_CACHE_MIN_TTL);
}

#[test]
fn repeated_failures_increase_backoff_after_expiry() {
    let cache = NativeCache::new(64, 1, 0, 1, 0, 1);
    let request = Message::query(
        9,
        Name::from_str("backoff.failure.test").unwrap(),
        RecordType::A,
    );
    let key = FailureKey::from_request(&request).unwrap();

    cache.remember_failure(cache.epoch(), key.clone());
    {
        let mut failures = cache.failures.lock(key.as_slice());
        let entry = failures.get_mut(&key).unwrap();
        assert_eq!(entry.ttl, FAILURE_CACHE_MIN_TTL);
        entry.expiry = Uptime::now() - Duration::from_secs(1);
    }
    assert!(cache.failure(key.as_slice(), &request).is_none());

    cache.remember_failure(cache.epoch(), key.clone());
    let mut failures = cache.failures.lock(key.as_slice());
    let entry = failures.get_mut(&key).unwrap();
    assert_eq!(entry.ttl, FAILURE_CACHE_MIN_TTL * 2);
    assert!(entry.expiry > Uptime::now() + FAILURE_CACHE_MIN_TTL);
}

#[test]
fn a_failure_that_keeps_coming_back_is_remembered_for_five_minutes() {
    let cache = NativeCache::new(64, 1, 0, 1, 0, 1);
    let request = Message::query(9, Name::from_str("dead.test").unwrap(), RecordType::A);
    let key = FailureKey::from_request(&request).unwrap();
    for _ in 0..u8::MAX {
        cache.remember_failure(cache.epoch(), key.clone());
        let mut failures = cache.failures.lock(key.as_slice());
        failures.get_mut(&key).unwrap().expiry = Uptime::now() - Duration::from_secs(1);
    }
    cache.remember_failure(cache.epoch(), key.clone());
    let mut failures = cache.failures.lock(key.as_slice());
    let expiry = failures.get_mut(&key).unwrap().expiry;
    assert!(
        expiry > Uptime::now() + FAILURE_CACHE_MAX_TTL - Duration::from_secs(1),
        "되풀이되는 실패를 RFC 9520 의 상한인 5분보다 짧게 기억합니다"
    );
    assert!(expiry <= Uptime::now() + FAILURE_CACHE_MAX_TTL);
}

#[test]
fn failures_together_hold_no_more_than_the_answers_may() {
    const CAPACITY: usize = 64;
    let cache = NativeCache::new(CAPACITY, 1, 0, 1, 0, 1);
    let request = |i: usize| {
        let mut option = 65_001u16.to_be_bytes().to_vec();
        option.extend_from_slice(&1_400u16.to_be_bytes());
        option.resize(4 + 1_400, 0);
        let name = Name::from_str(&format!("n{i}.failure.test")).unwrap();
        let mut request = Message::query(1, name, RecordType::A);
        request.additionals.push(Record::new(
            Name::root(),
            0,
            RData::Unknown(RecordType::OPT.0, option),
        ));
        request
    };
    let keys: Vec<FailureKey> = (0..CAPACITY * 4)
        .map(|i| FailureKey::from_request(&request(i)).unwrap())
        .collect();
    for key in &keys {
        cache.remember_failure(cache.epoch(), key.clone());
    }
    let held: usize = keys
        .iter()
        .filter(|key| cache.failure(key.as_slice(), &request(0)).is_some())
        .map(|key| key.as_slice().len())
        .sum();
    assert!(
        held <= CAPACITY * ENTRY_ALLOWANCE,
        "기억한 실패의 키가 {held} 바이트로, 응답 캐시가 쓸 수 있는 메모리를 넘습니다"
    );
}

#[test]
fn min_ttl_clamp() {
    let c = NativeCache::new(1024, 16, 60, 86400, 0, 60);
    let name = Name::from_str("x.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 0, &[rec("x.test", 5)], &[], &[], false);
    let Message { answers, .. } = c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .unwrap();
    assert!(answers[0].ttl > 5, "min_ttl 클램프로 5보다 커야");
}

#[test]
fn zero_max_ttl_disables_positive_and_negative_storage() {
    let cache = NativeCache::new(16, 1, 0, 0, 0, 0);
    let positive = Message::query(1, Name::from_str("positive.test").unwrap(), RecordType::A);
    cache.put(
        &positive,
        ResponseCode::NoError.0,
        &[rec("positive.test", 300)],
        &[],
        &[],
        false,
    );
    assert!(
        cache.get(&positive).is_none(),
        "max_ttl=0은 긍정 캐시를 꺼야 함"
    );

    let negative_name = Name::from_str("negative.test").unwrap();
    let negative = Message::query(2, negative_name.clone(), RecordType::A);
    let authority = soa("negative.test", 300, 300);
    cache.put(
        &negative,
        ResponseCode::NXDomain.0,
        &[],
        &[authority],
        &[],
        false,
    );
    assert!(
        cache.get(&negative).is_none(),
        "neg_max_ttl=0은 부정 캐시를 꺼야 함"
    );
}

#[test]
/// Extending them together would keep expired glue alive.
fn cached_sections_age_independently_without_extending_glue() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let name = Name::from_str("answer.ttl.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    let glue = rec("ns.ttl.test", 1);
    c.put(
        &request,
        ResponseCode::NoError.0,
        &[rec("answer.ttl.test", 100)],
        &[],
        &[glue],
        false,
    );

    backdate(&c, &request, 2);

    let Message {
        answers,
        additionals,
        ..
    } = c.get(&request).unwrap();
    assert_eq!(answers.len(), 1);
    assert!(answers[0].ttl <= 98);
    assert!(additionals.is_empty(), "만료된 glue를 연장해서는 안 됨");
}

#[test]
/// Served, it would read as an empty NOERROR: NODATA for a name that has the record.
fn an_expired_answer_is_removed_instead_of_served() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let request = Message::query(
        1,
        Name::from_str("expired.ttl.test").unwrap(),
        RecordType::A,
    );
    c.put(
        &request,
        ResponseCode::NoError.0,
        &[rec("expired.ttl.test", 1)],
        &[],
        &[],
        false,
    );
    backdate(&c, &request, 2);

    assert!(c.get(&request).is_none(), "수명이 다한 응답을 내보냈습니다");
    assert_eq!(c.len(), 0, "수명이 다한 항목이 남았습니다");
}

#[test]
fn max_ttl_caps_every_cached_response_section() {
    let cache = NativeCache::new(16, 1, 0, 5, 0, 5);
    let name = Name::from_str("answer.ttl.test").unwrap();
    let request = Message::query(1, name, RecordType::A);
    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[rec("answer.ttl.test", 300)],
        &[rec("authority.ttl.test", 300)],
        &[rec("additional.ttl.test", 300)],
        false,
    );

    let Message {
        answers,
        authorities,
        additionals,
        ..
    } = cache.get(&request).unwrap();
    assert!(answers.iter().all(|record| record.ttl <= 5));
    assert!(authorities.iter().all(|record| record.ttl <= 5));
    assert!(additionals.iter().all(|record| record.ttl <= 5));
}

#[test]
fn qtype_separated() {
    let c = NativeCache::new(1024, 16, 0, 86400, 0, 60);
    let name = Name::from_str("a.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 0, &[rec("a.test", 100)], &[], &[], false);
    assert!(c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .is_some());
    assert!(
        c.get(&Message::query(1, name.clone(), RecordType::AAAA))
            .is_none(),
        "qtype 분리"
    );
}

#[test]
fn negative_ttl_clamped_to_neg_min() {
    let c = NativeCache::new(1024, 16, 0, 86400, 30, 3600);
    let name = Name::from_str("nx2.test").unwrap();
    let authority = vec![soa("nx2.test", 5, 5)];
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 3, &[], &authority, &[], false);

    assert!(
        c.get(&Message::query(1, name.clone(), RecordType::A))
            .is_some(),
        "음성 캐시됨(neg_min으로 TTL 상향)"
    );
}

#[test]
fn cname_only_partial_answer_is_not_cached_as_address() {
    let c = NativeCache::new(1024, 16, 0, 86400, 0, 60);
    let name = Name::from_str("alias.test").unwrap();
    let cname = Record::new(
        name.clone(),
        300,
        RData::Cname(Name::from_str("target.test").unwrap()),
    );
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, ResponseCode::NoError.0, &[cname], &[], &[], false);
    assert!(c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .is_none());
}

#[test]
fn unrelated_rrset_cannot_make_lame_response_cacheable() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let request = Message::query(1, Name::from_str("victim.example").unwrap(), RecordType::A);
    c.put(
        &request,
        ResponseCode::NoError.0,
        &[rec("attacker.example", 300)],
        &[],
        &[],
        false,
    );
    assert!(c.get(&request).is_none());
}

#[test]
fn mismatched_class_cannot_complete_or_pollute_cache_entry() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let request = Message::query(1, Name::from_str("victim.example").unwrap(), RecordType::A);
    let mut wrong_class = rec("victim.example", 300);
    wrong_class.class = onetdns_proto::DnsClass(3);
    c.put(
        &request,
        ResponseCode::NoError.0,
        &[wrong_class.clone()],
        &[],
        &[],
        false,
    );
    assert!(c.get(&request).is_none());

    c.put(
        &request,
        ResponseCode::NoError.0,
        &[rec("victim.example", 300), wrong_class.clone()],
        &[wrong_class.clone()],
        &[wrong_class],
        false,
    );
    let Message {
        answers,
        authorities,
        additionals,
        ..
    } = c.get(&request).unwrap();
    assert_eq!(answers.len(), 1);
    assert!(answers
        .iter()
        .chain(&authorities)
        .chain(&additionals)
        .all(|record| record.class == onetdns_proto::DnsClass::IN));
}

#[test]
fn unrelated_soa_cannot_prove_negative_answer() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let request = Message::query(1, Name::from_str("victim.example").unwrap(), RecordType::A);
    c.put(
        &request,
        ResponseCode::NXDomain.0,
        &[],
        &[soa("attacker.example", 300, 300)],
        &[],
        false,
    );
    assert!(c.get(&request).is_none());
}

#[test]
fn nxdomain_with_terminal_positive_rrset_is_not_cached() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let request = Message::query(1, Name::from_str("victim.example").unwrap(), RecordType::A);
    c.put(
        &request,
        ResponseCode::NXDomain.0,
        &[rec("victim.example", 300)],
        &[soa("example", 300, 300)],
        &[],
        false,
    );
    assert!(c.get(&request).is_none());
}

#[test]
fn cname_terminal_rrset_remains_cacheable() {
    let c = NativeCache::new(16, 1, 0, 86400, 0, 60);
    let request = Message::query(1, Name::from_str("alias.example").unwrap(), RecordType::A);
    let cname = Record::new(
        Name::from_str("alias.example").unwrap(),
        300,
        RData::Cname(Name::from_str("target.example").unwrap()),
    );
    c.put(
        &request,
        ResponseCode::NoError.0,
        &[cname, rec("target.example", 300)],
        &[],
        &[],
        false,
    );
    assert!(c.get(&request).is_some());
}

#[test]
fn conflicting_alias_rrsets_are_never_cached() {
    let cache = NativeCache::new(16, 1, 0, 86_400, 0, 60);
    let owner = Name::from_str("alias.example").unwrap();
    let request = Message::query(1, owner.clone(), RecordType::A);
    let cname = Record::new(
        owner.clone(),
        300,
        RData::Cname(Name::from_str("target.example").unwrap()),
    );
    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[cname.clone(), rec("alias.example", 300)],
        &[],
        &[],
        false,
    );
    assert!(cache.get(&request).is_none());

    let conflicting = Record::new(
        owner,
        300,
        RData::Cname(Name::from_str("other.example").unwrap()),
    );
    cache.put(
        &request,
        ResponseCode::NoError.0,
        &[cname, conflicting, rec("target.example", 300)],
        &[],
        &[],
        false,
    );
    assert!(cache.get(&request).is_none());
}

#[test]
fn unproven_empty_noerror_is_not_cached() {
    let c = NativeCache::new(1024, 16, 0, 86400, 0, 60);
    let name = Name::from_str("lame.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, ResponseCode::NoError.0, &[], &[], &[], false);
    assert!(c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .is_none());
}
