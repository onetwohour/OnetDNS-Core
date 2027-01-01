use super::*;

use onetdns_proto::{Name, RData, Record};

use crate::cache::key::FlightKey;
use crate::cache::testing::{rec, reply, rrsig, soa};
use crate::cache::ttl::FAILURE_CACHE_MIN_TTL;
use crate::outcome::ResolveFailure;

#[test]
fn each_answer_says_when_to_ask_for_it_again() {
    let request = Message::query(1, Name::from_str("due.example").unwrap(), RecordType::A);
    let alias = |ttl| {
        let target = RData::Cname(Name::from_str("none.example").unwrap());
        Record::new(request.questions[0].name.clone(), ttl, target)
    };
    let (none, name) = (Vec::new(), "due.example");
    let nxdomain = ResponseCode::NXDomain.0;
    let end = |minimum| vec![soa("example", 3600, minimum)];
    let ruled = Some(&FilterVerdict::Drop);
    let answers = [
        ("address", 0, vec![rec(name, 100)], none.clone(), None, 90),
        ("one second", 0, vec![rec(name, 1)], none.clone(), None, 1),
        (
            "two addresses",
            0,
            vec![rec(name, 100), rec(name, 50)],
            none.clone(),
            None,
            45,
        ),
        ("alias of nothing", 0, vec![alias(120)], end(5), None, 4),
        ("no such name", nxdomain, none.clone(), end(100), None, 100),
        ("no data", 0, none.clone(), end(100), None, 100),
        (
            "name server rule",
            0,
            vec![rec(name, 100)],
            none,
            ruled,
            100,
        ),
    ];
    for (case, rcode, records, authorities, rule, due) in answers {
        for pct in [Some(90), None] {
            let mut cache = NativeCache::with_ttls(16, 1, [0, 86_400, 0, 86_400]);
            cache.prefetch_pct = pct;
            let sections = [records.clone(), authorities.clone(), Vec::new()];
            let mut answer = reply(&request, rcode, false, sections);
            let key = FlightKey::from_request(&request).unwrap();
            let key = cache.hashed(key.as_slice());
            let asked = Asked::now(key, &request);
            cache.store(cache.epoch(), asked, &mut answer, rule, false);
            let lifetime = cache.find(key).unwrap().lifetime_secs();
            let due = if pct.is_some() { due } else { lifetime };
            assert_eq!(cache.due(&request), due, "{case}, prefetch={pct:?}");
        }
    }
}

impl NativeCache {
    pub fn with_ttls(
        capacity: usize,
        shards: usize,
        [min, max, neg_min, neg_max]: [u32; 4],
    ) -> Self {
        let ttls = TtlBounds {
            min,
            max,
            neg_min,
            neg_max,
        };
        Self::new(capacity.into(), shards, ttls)
    }

    pub(crate) fn shard_count(&self) -> usize {
        self.table.shard_count()
    }

    pub(super) fn get(&self, request: &Message) -> Option<Message> {
        self.outcome(request)?.into_response()
    }

    pub(super) fn put(
        &self,
        request: &Message,
        rcode: u16,
        answers: &[Record],
        authorities: &[Record],
        additionals: &[Record],
        authentic: bool,
    ) {
        let Some(key) = FlightKey::from_request(request) else {
            return;
        };
        let sections = [answers.to_vec(), authorities.to_vec(), additionals.to_vec()];
        let mut response = reply(request, rcode, authentic, sections);
        let asked = Asked::now(self.hashed(key.as_slice()), request);
        self.store(self.epoch(), asked, &mut response, None, false);
    }

    pub(crate) fn len(&self) -> usize {
        self.table.len()
    }

    fn lose(&self, request: &Message) {
        let key = FlightKey::from_request(request).unwrap();
        let lost = ResolveOutcome::Failure(ResolveFailure::TransportExhausted);
        let asked = Asked::now(self.hashed(key.as_slice()), request);
        self.fail(self.epoch(), asked, &lost);
    }

    fn end_failure(&self, request: &Message) {
        let (ttl, _) = self.failure(request).expect("끝낼 실패가 없습니다");
        self.backdate(request, ttl);
    }
}

#[test]
fn answers_of_thousands_of_records_cannot_grow_the_cache_past_its_budget() {
    let query =
        |id: u16, name: &str| Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
    let cache = NativeCache::with_ttls(64, 1, [0, 86400, 0, 60]);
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
fn settings_that_take_all_the_memory_leave_only_the_part_kept_for_responses() {
    if !onetdns_core::test_process::in_child() {
        return onetdns_core::test_process::run_alone(
            "cache::store::tests::settings_that_take_all_the_memory_leave_only_the_part_kept_for_responses",
        );
    }
    let caches = [64, 0].map(|entries| NativeCache::with_ttls(entries, 1, [0, 86400, 0, 60]));
    let request = Message::query(1, Name::from_str("a.test").unwrap(), RecordType::A);
    let holds = |cache: &NativeCache| {
        cache.put(&request, 0, &[rec("a.test", 300)], &[], &[], false);
        cache.get(&request).is_some()
    };
    assert_eq!(caches.each_ref().map(holds), [true, true]);
    let _taken = onetdns_core::test_process::settings_that_take_all_the_memory();
    assert_eq!(caches.each_ref().map(holds), [false, true]);
}

#[test]
fn a_cache_sized_by_memory_may_fill_the_part_kept_for_responses() {
    let part = Capacity::ByMemory.bytes();
    let most = NativeCache::with_ttls(0, 1, [0, 86400, 0, 60])
        .table
        .most_bytes();
    let least = part - Table::LEAST_SLOT - onetdns_core::order::UNIT;
    assert!((least..=part).contains(&most), "{most}/{part}");
}

#[test]
fn a_cache_of_one_entry_still_holds_an_answer() {
    let cache = NativeCache::with_ttls(1, 16, [0, 86400, 0, 60]);
    let request = Message::query(1, Name::from_str("one.weight.test").unwrap(), RecordType::A);
    cache.put(&request, 0, &[rec("one.weight.test", 300)], &[], &[], false);
    assert!(
        cache.get(&request).is_some(),
        "항목이 하나뿐인 캐시가 응답을 담지 못했습니다"
    );
}

#[test]
fn positive_hit_decrements_ttl() {
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 0, 60]);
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
fn shard_count_and_total_entries_never_exceed_configured_capacity() {
    fn fill(cache: &NativeCache, count: usize) {
        for index in 0..count {
            let name = format!("entry-{index}.capacity.test");
            let request =
                Message::query(index as u16, Name::from_str(&name).unwrap(), RecordType::A);
            cache.put(&request, 0, &[rec(&name, 300)], &[], &[], false);
        }
    }

    let tiny = NativeCache::with_ttls(3, 16, [0, 86400, 0, 60]);
    assert_eq!(tiny.shard_count(), 2, "shards must shrink below capacity");
    fill(&tiny, 1_000);
    assert!(
        tiny.len() <= 3,
        "actual entries exceeded configured capacity"
    );

    let uneven = NativeCache::with_ttls(17, 16, [0, 86400, 0, 60]);
    assert_eq!(uneven.shard_count(), 16);
    fill(&uneven, 2_000);
    assert!(
        uneven.len() <= 17,
        "remainder distribution exceeded capacity"
    );
}

#[test]
fn negative_cached() {
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 0, 60]);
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
    let cache = NativeCache::with_ttls(16, 1, [60, 86_400, 0, 60]);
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
fn unauthenticated_signed_cache_is_capped_by_rrsig_expiration() {
    let cache = NativeCache::with_ttls(16, 1, [120, 86_400, 0, 60]);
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
fn direct_rrsig_query_is_cacheable_only_when_not_authenticated() {
    let cache = NativeCache::with_ttls(16, 1, [120, 86_400, 0, 60]);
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
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 0, 60]);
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
    let cache = NativeCache::with_ttls(CAPACITY, 1, [0, 1, 0, 1]);
    // Half, so that no shard overflows from keys hashing unevenly.
    let requests: Vec<_> = (0..CAPACITY / 2)
        .map(|i| {
            let name = Name::from_str(&format!("n{i}.failure.test")).unwrap();
            Message::query(1, name, RecordType::A)
        })
        .collect();
    for request in &requests {
        cache.lose(request);
    }
    let answered = |request: &&Message| cache.get(request).is_some();
    let remembered = requests.iter().filter(answered).count();
    assert_eq!(
        remembered,
        requests.len(),
        "응답 캐시 용량 안의 실패를 잊었습니다"
    );
}

#[test]
fn a_failure_reported_while_remembered_is_not_a_repeat() {
    let cache = NativeCache::with_ttls(64, 1, [0, 1, 0, 1]);
    let request = Message::query(9, Name::from_str("joined.test").unwrap(), RecordType::A);
    for _ in 0..7 {
        cache.lose(&request);
    }
    assert_eq!(
        cache.failure(&request).unwrap(),
        (FAILURE_CACHE_MIN_TTL, true)
    );
}

#[test]
fn repeated_failures_increase_backoff_after_expiry() {
    let cache = NativeCache::with_ttls(64, 1, [0, 1, 0, 1]);
    let request = Message::query(
        9,
        Name::from_str("backoff.failure.test").unwrap(),
        RecordType::A,
    );
    cache.lose(&request);
    assert_eq!(cache.failure(&request).unwrap().0, FAILURE_CACHE_MIN_TTL);
    let answer = cache.get(&request).unwrap();
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
    cache.end_failure(&request);
    assert!(cache.get(&request).is_none());

    cache.lose(&request);
    assert_eq!(
        cache.failure(&request).unwrap(),
        (FAILURE_CACHE_MIN_TTL * 2, true)
    );
}

#[test]
fn an_entry_is_cleared_out_once_nothing_can_use_it() {
    let mut cache = NativeCache::with_ttls(64, 1, [0, 60, 0, 60]);
    let query = |name| Message::query(9, Name::from_str(name).unwrap(), RecordType::A);
    let (answered, failed) = (query("answer.ended.test"), query("failure.ended.test"));
    cache.put(
        &answered,
        0,
        &[rec("answer.ended.test", 60)],
        &[],
        &[],
        false,
    );
    cache.lose(&failed);
    let ends = |cache: &NativeCache, request: &Message| {
        let key = FlightKey::from_request(request).unwrap();
        let entry = cache.find(cache.hashed(key.as_slice())).unwrap();
        let now = Uptime::now();
        u64::from(entry.age(now)) + cache.secs_of_use(&entry, now)
    };
    let failure = FAILURE_CACHE_MIN_TTL + FAILURE_CACHE_MAX_TTL;
    assert_eq!(ends(&cache, &answered), 60);
    assert_eq!(ends(&cache, &failed), failure.as_secs());
    cache.stale = Some(crate::cache::testing::RULES);
    cache.put(
        &answered,
        0,
        &[rec("answer.ended.test", 60)],
        &[],
        &[],
        false,
    );
    let window = crate::cache::testing::RULES.window_secs;
    assert_eq!(ends(&cache, &answered), 60 + window);
}

#[test]
fn a_failure_takes_the_place_of_an_answer_only_once_it_expires() {
    let cache = NativeCache::with_ttls(64, 1, [0, 60, 0, 60]);
    let name = Name::from_str("stored.test").unwrap();
    let request = Message::query(9, name.clone(), RecordType::A);
    let mut response = request.clone();
    response.header.response = true;
    response.answers.push(rec("stored.test", 60));
    let key = FlightKey::from_request(&request).unwrap();
    let key = cache.hashed(key.as_slice());
    let asked = Asked::now(key, &request);
    cache.store(cache.epoch(), asked, &mut response, None, false);
    cache.lose(&request);
    assert_eq!(cache.get(&request).unwrap().answers.len(), 1);

    cache.backdate(&request, Duration::from_secs(61));
    cache.lose(&request);
    let answer = cache.get(&request).unwrap();
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
}

#[test]
fn failures_together_hold_no_more_than_the_answers_may() {
    const CAPACITY: usize = 64;
    let cache = NativeCache::with_ttls(CAPACITY, 1, [0, 1, 0, 1]);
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
    let requests: Vec<Message> = (0..CAPACITY * 4).map(request).collect();
    for request in &requests {
        cache.lose(request);
    }
    let held: usize = cache.table.charged()[0].iter().sum();
    assert!(
        held <= CAPACITY * ENTRY_ALLOWANCE,
        "기억한 실패가 {held} 바이트로, 응답 캐시가 쓸 수 있는 메모리를 넘습니다"
    );
}

#[test]
fn min_ttl_clamp() {
    let c = NativeCache::with_ttls(1024, 16, [60, 86400, 0, 60]);
    let name = Name::from_str("x.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, 0, &[rec("x.test", 5)], &[], &[], false);
    let Message { answers, .. } = c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .unwrap();
    assert!(answers[0].ttl > 5, "min_ttl 클램프로 5보다 커야");

    c.put(&request, 0, &[rec("x.test", 0)], &[], &[], false);
    assert!(c.get(&request).is_some());
}

#[test]
fn an_answer_from_the_shared_cache_is_not_raised_to_the_minimum_again() {
    let c = NativeCache::with_ttls(16, 1, [60, 86400, 30, 60]);
    let request = Message::query(1, Name::from_str("x.test").unwrap(), RecordType::A);
    let key = FlightKey::from_request(&request).unwrap();
    let key = c.hashed(key.as_slice());
    let positive = [vec![rec("x.test", 5)], Vec::new(), Vec::new()];
    let negative = [Vec::new(), vec![soa("test", 5, 5)], Vec::new()];
    for (sections, minimum) in [(positive, 60), (negative, 30)] {
        for (raised_before, lifetime) in [(true, 5), (false, minimum)] {
            let mut response = reply(&request, 0, false, sections.clone());
            let asked = Asked::now(key, &request);
            let kept = c.store(c.epoch(), asked, &mut response, None, raised_before);
            let entry = c.find_again(kept.unwrap()).unwrap();
            assert_eq!(entry.lifetime_secs(), lifetime, "{sections:?}");
        }
    }
}

#[test]
fn a_denial_lasts_no_longer_than_its_signatures() {
    for (signed_for, kept) in [(5, 1..=5), (3600, 60..=60)] {
        let cache = NativeCache::with_ttls(16, 1, [0, 86_400, 60, 60]);
        let name = Name::from_str("gone.example.test").unwrap();
        let request = Message::query(1, name, RecordType::A);
        let authority = [
            soa("example.test", 60, 60),
            rrsig("example.test", RecordType::SOA, 60, signed_for),
        ];
        let rcode = ResponseCode::NXDomain.0;
        cache.put(&request, rcode, &[], &authority, &[], false);
        let key = FlightKey::from_request(&request).unwrap();
        let entry = cache.find(cache.hashed(key.as_slice())).unwrap();
        assert!(kept.contains(&entry.lifetime_secs()), "{signed_for}");
    }
}

#[test]
fn a_denial_goes_out_with_its_own_cap_and_the_opt_as_it_was() {
    let cache = NativeCache::with_ttls(16, 1, [0, 600, 0, 60]);
    let name = Name::from_str("victim.example").unwrap();
    let request = Message::query(1, name, RecordType::A);
    let edns = onetdns_proto::Edns {
        dnssec_ok: true,
        ..Default::default()
    };
    let opt = edns.try_to_record().unwrap();
    let mut response = request.clone();
    response.header.rcode = ResponseCode::NXDomain.0;
    response.authorities.push(soa("attacker.example", 300, 300));
    response.additionals.push(opt.clone());
    let key = FlightKey::from_request(&request).unwrap();
    let key = cache.hashed(key.as_slice());
    let asked = Asked::now(key, &request);
    cache.store(cache.epoch(), asked, &mut response, None, false);
    assert_eq!(response.authorities[0].ttl, 60);
    assert_eq!(response.additionals[0].ttl, opt.ttl);
}

#[test]
fn zero_max_ttl_disables_positive_and_negative_storage() {
    let cache = NativeCache::with_ttls(16, 1, [0, 0, 0, 0]);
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
fn an_answer_lasts_as_long_as_the_first_of_its_records_to_expire() {
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
    let request = Message::query(1, Name::from_str("answer.ttl.test").unwrap(), RecordType::A);
    let answer = rec("answer.ttl.test", 100);
    let glue = rec("ns.ttl.test", 40);
    c.put(
        &request,
        ResponseCode::NoError.0,
        &[answer],
        &[],
        &[glue],
        false,
    );

    c.backdate(&request, Duration::from_secs(30));
    let Message {
        answers,
        additionals,
        ..
    } = c.get(&request).unwrap();
    assert!((69..=70).contains(&answers[0].ttl));
    assert!((9..=10).contains(&additionals[0].ttl));

    c.backdate(&request, Duration::from_secs(40));
    assert!(c.get(&request).is_none(), "만료된 glue를 연장했습니다");
}

#[test]
fn a_renewal_that_could_not_be_asked_does_not_count_as_a_failure() {
    let cache = NativeCache::with_ttls(16, 1, [0, 86_400, 0, 86_400]);
    let request = Message::query(1, Name::from_str("busy.example").unwrap(), RecordType::A);
    cache.put(&request, 0, &[rec("busy.example", 300)], &[], &[], false);
    let key = FlightKey::from_request(&request).unwrap();
    let key = cache.hashed(key.as_slice());
    let wait = |failure| {
        let asked = Asked::now(key, &request);
        cache.fail(cache.epoch(), asked, &ResolveOutcome::Failure(failure));
        let entry = cache.find(key).unwrap();
        let age = entry.age(Uptime::now());
        entry.marks().due().saturating_sub(age)
    };
    for _ in 0..3 {
        assert!(wait(ResolveFailure::Busy) <= 1);
    }
    assert!(wait(ResolveFailure::TransportExhausted) <= 1);
    assert!(wait(ResolveFailure::TransportExhausted) <= 2);
}

#[test]
fn an_expired_answer_is_removed_instead_of_served() {
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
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
    c.backdate(&request, Duration::from_secs(2));

    assert!(c.get(&request).is_none(), "수명이 다한 응답을 내보냈습니다");
    assert_eq!(c.len(), 0, "수명이 다한 항목이 남았습니다");

    let fresh = [rec("expired.ttl.test", 300)];
    c.put(&request, ResponseCode::NoError.0, &fresh, &[], &[], false);
    let key = FlightKey::from_request(&request).unwrap();
    c.remove_expired(c.hashed(key.as_slice()), Uptime::now());
    assert_eq!(c.len(), 1, "그사이 새로 담긴 답을 지웠습니다");
}

#[test]
fn max_ttl_caps_every_cached_response_section() {
    let cache = NativeCache::with_ttls(16, 1, [0, 5, 0, 5]);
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
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 0, 60]);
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
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 30, 3600]);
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
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 0, 60]);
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
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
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
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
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
        &[rec("victim.example", 300), wrong_class],
        &[],
        &[],
        false,
    );
    assert!(c.get(&request).is_none());
}

#[test]
fn unrelated_soa_cannot_prove_negative_answer() {
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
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
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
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
    let c = NativeCache::with_ttls(16, 1, [0, 86400, 0, 60]);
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
    let cache = NativeCache::with_ttls(16, 1, [0, 86_400, 0, 60]);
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
    let c = NativeCache::with_ttls(1024, 16, [0, 86400, 0, 60]);
    let name = Name::from_str("lame.test").unwrap();
    let request = Message::query(1, name.clone(), RecordType::A);
    c.put(&request, ResponseCode::NoError.0, &[], &[], &[], false);
    assert!(c
        .get(&Message::query(1, name.clone(), RecordType::A))
        .is_none());
}
