use super::*;

use std::net::Ipv4Addr;
use std::time::Duration;

use onetdns_core::order::Digest;
use onetdns_core::FilterVerdict;
use onetdns_proto::{ede_code, Edns, RData, RecordType, ResponseCode};

use crate::cache::entry::Entry;
use crate::cache::testing::{address, query, reply, rrsig, soa, NEW, OLD};
use crate::cache::wire::{scan_query, KeyBuffer};
use crate::outcome::ResolveFailure;

const FAILED: ResolveOutcome = ResolveOutcome::Failure(ResolveFailure::TransportExhausted);

impl CacheSlot {
    pub(crate) fn kept(&self) -> Option<CacheHandle> {
        self.0.lock_recover().clone()
    }
}

impl CacheHandle {
    pub(crate) fn shard_count(&self) -> usize {
        self.cache.shard_count()
    }

    /// As a client gets it `after` from now, if the wire path has it.
    fn sent(&self, request: &Message, tag: u64, after: Duration) -> Option<Message> {
        self.sent_by(true, request, tag, after)
    }

    fn sent_by(
        &self,
        recursive: bool,
        request: &Message,
        tag: u64,
        after: Duration,
    ) -> Option<Message> {
        let packet = request.try_encode().unwrap();
        let mut key = KeyBuffer::default();
        let scanned = scan_query(&packet, &mut key).unwrap();
        let now = Uptime::now() + after;
        let hit = self.wire_get(self.hashed(scanned.key), tag, now)?;
        let mut out = Writer::new();
        assert!(hit.write(&scanned, recursive, &mut out));
        if let Some(edns) = scanned.edns {
            let mut opt = out.append_opt(1232, edns.dnssec_ok);
            opt.push_encoded(hit.ede());
            opt.finish(0);
        }
        Some(Message::parse(&out.buf).unwrap())
    }
}

fn capped(max: u32) -> CacheHandle {
    CacheHandle::new(NativeCache::with_ttls(16, 1, [0, max, 0, 60]))
}

fn handle() -> CacheHandle {
    capped(86_400)
}

fn answered(request: &Message, ttl: u32) -> ResolveOutcome {
    ResolveOutcome::Response(address(request, ttl, OLD))
}

fn with_edns(mut request: Message, dnssec_ok: bool) -> Message {
    let edns = Edns {
        dnssec_ok,
        ..Default::default()
    };
    request.edns = Some(edns);
    request
}

#[test]
fn a_reply_is_copied_with_its_own_header_and_opt() {
    let handle = handle();
    for (asked, name) in [(1, "copied.example"), (2, "COPIED.Example")] {
        let request = with_edns(query(name), false);
        let outcome = answered(&request, 300);
        let kept = handle.keep(handle.epoch(), &request, outcome);
        let ticket = kept.ticket().unwrap();
        let mut reply = kept.into_response().unwrap();
        reply.header.id = asked;
        reply.header.recursion_available = true;
        reply.header.authoritative = true;
        let mut edns = Edns::default();
        edns.push_ede(ede_code::OTHER, "why");
        reply.edns = Some(edns);
        let expected = reply.try_encode().unwrap();

        let mut out = Writer::new();
        let mut write = |room| handle.write_kept(ticket, &reply, room, 7, &mut out);
        assert!(!write(expected.len() - 1), "자리를 넘는 답을 썼습니다");
        assert!(write(expected.len()));
        assert_eq!(out.buf, expected);
    }
}

#[test]
fn an_answer_replaced_meanwhile_is_neither_copied_nor_vouched_for() {
    let handle = handle();
    let request = query("race.example.test");
    let old = handle.keep(handle.epoch(), &request, answered(&request, 300));
    let new = ResolveOutcome::Response(address(&request, 300, NEW));
    let new = handle.keep(handle.epoch(), &request, new);

    let write = |kept: &ResolveOutcome, answer: Ipv4Addr| {
        let reply = address(&request, 300, answer);
        let ticket = kept.ticket().unwrap();
        handle.write_kept(ticket, &reply, usize::MAX, 7, &mut Writer::new())
    };
    assert!(!write(&old, OLD));
    assert!(handle.sent(&request, 7, Duration::ZERO).is_none());
    assert!(write(&new, NEW));
    let sent = handle.sent(&request, 7, Duration::ZERO).unwrap();
    assert!(matches!(sent.answers[0].rdata, RData::A(NEW)));
}

#[test]
fn an_answer_too_long_for_one_client_is_vouched_for_to_the_rest() {
    let handle = handle();
    let request = query("long.example.test");
    let kept = handle.keep(handle.epoch(), &request, answered(&request, 300));
    let ticket = kept.ticket().unwrap();
    let reply = kept.into_response().unwrap();
    assert!(!handle.write_kept(ticket, &reply, 20, 7, &mut Writer::new()));
    assert!(handle.sent(&request, 7, Duration::ZERO).is_some());
}

#[test]
fn a_hit_longer_than_the_writer_takes_is_not_begun() {
    let handle = handle();
    let request = query("long.example.test");
    let kept = handle.keep(handle.epoch(), &request, answered(&request, 300));
    handle.vouch(&kept, 7);
    let packet = request.try_encode().unwrap();
    let mut key = KeyBuffer::default();
    let scanned = scan_query(&packet, &mut key).unwrap();
    let key = handle.hashed(scanned.key);
    let hit = handle.wire_get(key, 7, Uptime::now()).unwrap();
    let len = kept.into_response().unwrap().try_encode().unwrap().len();
    for (limit, written) in [(len - 1, 0), (len, len)] {
        let mut out = Writer::with_limit(limit);
        assert_eq!(hit.write(&scanned, true, &mut out), written > 0);
        assert_eq!(out.buf.len(), written);
    }
}

#[test]
fn the_wire_path_uses_only_what_its_own_filter_let_through() {
    let handle = handle();
    let request = query("generation.example.test");
    let kept = handle.keep(handle.epoch(), &request, answered(&request, 5));
    let sent = |tag, secs| handle.sent(&request, tag, Duration::from_secs(secs));
    assert!(sent(7, 0).is_none(), "아무도 승인하지 않은 답을 냈습니다");
    handle.vouch(&kept, 7);
    assert!(sent(7, 0).is_some());
    assert!(sent(8, 0).is_none());
    assert!(
        handle.stored_outcome(&request).is_some(),
        "다른 필터의 답이라고 일반 경로에서까지 버리면 안 됩니다"
    );
    assert!(sent(7, 5).is_none(), "수명이 다한 답을 냈습니다");
}

#[test]
fn writes_that_started_before_a_clear_do_not_land_after_it() {
    let handle = handle();
    let request = query("epoch.example.test");
    let before = handle.epoch();
    handle.clear();

    let kept = handle.keep(before, &request, answered(&request, 300));
    assert_eq!(kept.ticket(), None);
    assert!(
        handle.stored_outcome(&request).is_none(),
        "비우기 전에 시작한 답이 담겼습니다"
    );
    handle.keep(before, &request, FAILED);
    assert!(
        !handle.remembers_failure(&request),
        "비우기 전에 시작한 실패가 기억됐습니다"
    );

    let fresh = ResolveOutcome::Response(address(&request, 300, NEW));
    let fresh = handle.keep(handle.epoch(), &request, fresh);
    assert!(fresh.ticket().is_some());
    for ttl in [300, 0] {
        handle.keep(before, &request, answered(&request, ttl));
    }
    let Some(ResolveOutcome::Kept(answer, _)) = handle.stored_outcome(&request) else {
        panic!("비운 뒤에 담긴 답이 없습니다");
    };
    assert!(matches!(answer.answers[0].rdata, RData::A(NEW)));

    handle.clear();
    handle.keep(handle.epoch(), &request, FAILED);
    assert!(
        handle.remembers_failure(&request),
        "지금 세대로 시작한 실패는 기억돼야 합니다"
    );
}

#[test]
fn every_path_counts_the_ttl_down() {
    let handle = handle();
    let request = query("aging.example.test");
    let kept = handle.keep(handle.epoch(), &request, answered(&request, 300));
    handle.vouch(&kept, 7);
    handle.backdate(&request, Duration::from_secs(30));
    let stored = handle.stored_outcome(&request).unwrap();
    let ticket = stored.ticket().unwrap();
    let stored = stored.into_response().unwrap();
    let mut copied = Writer::new();
    assert!(handle.write_kept(ticket, &stored, usize::MAX, 7, &mut copied));
    let copied = Message::parse(&copied.buf).unwrap();
    let sent = handle.sent(&request, 7, Duration::ZERO).unwrap();
    for answer in [stored, copied, sent] {
        let left = answer.answers[0].ttl;
        assert!((260..=270).contains(&left), "{left}");
    }
}

#[test]
fn the_wire_path_leaves_an_answer_to_be_asked_for_again() {
    for (prefetch_pct, ends) in [(Some(90), 30), (None, 40)] {
        let mut cache = NativeCache::with_ttls(16, 1, [0, 86_400, 0, 60]);
        cache.prefetch_pct = prefetch_pct;
        let handle = CacheHandle::new(cache);
        let request = query("due.example");
        let kept = handle.keep(handle.epoch(), &request, answered(&request, 100));
        handle.vouch(&kept, 7);
        handle.backdate(&request, Duration::from_secs(60));
        let hit = |secs| {
            let sent = handle.sent(&request, 7, Duration::from_secs(secs));
            sent.is_some()
        };
        assert_eq!(
            [hit(ends - 2), hit(ends)],
            [true, false],
            "{prefetch_pct:?}"
        );
    }
}

#[test]
fn a_stored_answer_goes_out_with_the_ttls_it_is_kept_with() {
    let request = query("capped.example.test");
    for (positive, expected) in [(true, (60, true)), (false, (300, false))] {
        let handle = CacheHandle {
            positive,
            ..capped(60)
        };
        let outcome = handle.keep(handle.epoch(), &request, answered(&request, 300));
        let stored = outcome.ticket().is_some();
        assert_eq!(handle.stored_outcome(&request).is_some(), stored);
        if stored {
            handle.vouch(&outcome, 7);
            let sent = handle.sent(&request, 7, Duration::ZERO).unwrap();
            assert_eq!(sent.answers[0].ttl, 60);
        }
        let answer = outcome.into_response().unwrap();
        assert_eq!(
            (answer.answers[0].ttl, stored),
            expected,
            "답을 담는 캐시 {positive}"
        );
    }
}

#[test]
fn a_hit_offers_the_recursion_of_this_server_not_of_its_upstream() {
    let handle = handle();
    let request = query("offer.example.test");
    let mut answer = address(&request, 300, OLD);
    answer.header.recursion_available = true;
    let kept = handle.keep(handle.epoch(), &request, ResolveOutcome::Response(answer));
    handle.vouch(&kept, 7);
    for recursive in [true, false] {
        let sent = handle.sent_by(recursive, &request, 7, Duration::ZERO);
        assert_eq!(sent.unwrap().header.recursion_available, recursive);
    }
}

#[test]
fn a_cache_of_minimal_answers_trims_them_but_leaves_denials_their_soa() {
    let mut cache = NativeCache::with_ttls(16, 1, [0, 86_400, 0, 60]);
    cache.minimal = true;
    let handle = CacheHandle::new(cache);
    for (name, answered, left) in [("some.example", true, 0), ("none.example", false, 1)] {
        let request = query(name);
        let mut answer = address(&request, 300, OLD);
        answer.authorities = vec![soa("example", 300, 300)];
        if !answered {
            answer.answers.clear();
        }
        let kept = handle.keep(handle.epoch(), &request, ResolveOutcome::Response(answer));
        handle.vouch(&kept, 7);
        let sent = handle.sent(&request, 7, Duration::ZERO).unwrap();
        assert_eq!(sent.authorities.len(), left, "{name}");
        let made = kept.into_response().unwrap();
        assert_eq!(made.authorities.len(), left, "{name}");
    }
}

#[test]
fn a_signature_that_ends_early_ends_the_wire_answer_too() {
    let handle = handle();
    let request = with_edns(query("signed.example.test"), true);
    let mut answer = address(&request, 300, OLD);
    answer
        .answers
        .push(rrsig("signed.example.test", RecordType::A, 300, 5));
    let kept = handle.keep(handle.epoch(), &request, ResolveOutcome::Response(answer));
    handle.vouch(&kept, 7);
    let sent = |secs| handle.sent(&request, 7, Duration::from_secs(secs));
    let first = sent(0).unwrap();
    assert!(first.answers.iter().all(|record| record.ttl <= 5));
    assert!(first.edns.as_ref().unwrap().dnssec_ok);
    assert!(sent(5).is_none());
}

#[test]
fn a_stored_answer_ends_the_run_of_failures() {
    let request = query("recovered.example.test");
    for positive in [true, false] {
        let handle = CacheHandle {
            positive,
            ..handle()
        };
        let epoch = handle.epoch();
        handle.keep(epoch, &request, FAILED);
        assert!(handle.remembers_failure(&request));
        handle.keep(epoch, &request, answered(&request, 300));
        assert!(
            !handle.remembers_failure(&request),
            "답을 받고도 실패 기록을 남겼습니다 (positive={positive})"
        );
    }
}

#[test]
fn a_nameserver_rule_stays_with_its_answer_and_keeps_it_off_the_wire_path() {
    let handle = handle();
    let request = query("ruled.example.test");
    let outcome = ResolveOutcome::NsRule(address(&request, 300, OLD), FilterVerdict::Drop);
    let kept = handle.keep(handle.epoch(), &request, outcome);
    assert_eq!(kept.ticket(), None, "정책을 거치지 않고 복사될 수 있습니다");
    assert!(handle.sent(&request, 7, Duration::ZERO).is_none());
    assert!(
        matches!(
            handle.stored_outcome(&request),
            Some(ResolveOutcome::NsRule(answer, FilterVerdict::Drop)) if answer.answers.len() == 1
        ),
        "캐시 적중은 답과 함께 규칙을 돌려줘야 합니다"
    );
}

#[test]
fn a_remembered_failure_is_not_on_the_wire_path() {
    let handle = handle();
    let request = query("failed.example.test");
    let kept = handle.keep(handle.epoch(), &request, FAILED);
    assert_eq!(kept.ticket(), None);
    assert!(handle.sent(&request, 7, Duration::ZERO).is_none());
    assert!(handle.remembers_failure(&request));
}

#[test]
fn a_denial_is_on_the_wire_path_with_its_soa() {
    let handle = handle();
    let request = query("none.example.test");
    let end = vec![soa("example.test", 3600, 40)];
    let denied = reply(
        &request,
        ResponseCode::NXDomain.0,
        false,
        [Vec::new(), end, Vec::new()],
    );
    let kept = handle.keep(handle.epoch(), &request, ResolveOutcome::Response(denied));
    handle.vouch(&kept, 7);
    let sent = handle.sent(&request, 7, Duration::from_secs(10)).unwrap();
    assert_eq!(sent.header.rcode, ResponseCode::NXDomain.0);
    assert!(sent.header.recursion_available);
    assert!((29..=30).contains(&sent.authorities[0].ttl));
    assert!(handle.sent(&request, 7, Duration::from_secs(40)).is_none());
}

#[test]
fn a_truncated_answer_or_one_without_a_lifetime_is_not_stored() {
    let handle = handle();
    let request = query("cut.example.test");
    let mut cut = address(&request, 300, OLD);
    cut.header.truncated = true;
    for answer in [cut, address(&request, 0, OLD)] {
        let kept = handle.keep(handle.epoch(), &request, ResolveOutcome::Response(answer));
        assert_eq!(kept.ticket(), None);
        assert!(handle.stored_outcome(&request).is_none());
    }
}

#[test]
fn the_reasons_of_an_answer_go_only_to_clients_with_edns() {
    let handle = handle();
    let request = query("reason.example.test");
    let mut answer = address(&request, 300, OLD);
    let mut edns = Edns::default();
    edns.push_ede(ede_code::STALE_ANSWER, "old");
    edns.options.push(onetdns_proto::EDNS_PADDING, &[0; 9]);
    answer.edns = Some(edns);
    let kept = handle.keep(handle.epoch(), &request, ResolveOutcome::Response(answer));
    handle.vouch(&kept, 7);

    let stored = handle.stored_outcome(&request).unwrap();
    let stored = stored.into_response().unwrap();
    let edns = stored.edns.as_ref().unwrap();
    assert_eq!(edns.ede().unwrap(), (ede_code::STALE_ANSWER, "old".into()));
    let sent = handle.sent(&request, 7, Duration::ZERO).unwrap();
    assert!(sent.additionals.is_empty());
    let sent = handle.sent(&with_edns(request, false), 7, Duration::from_secs(9));
    let sent = sent.unwrap();
    let mut reason = Edns::default();
    reason.push_ede(ede_code::STALE_ANSWER, "old");
    assert_eq!(sent.edns, Some(reason));
}

#[test]
fn a_local_answer_never_ages_and_stays_until_it_changes() {
    let handle = handle();
    let request = query("nas.example.test");
    let keep = |id, ttl| {
        let mut asked = request.clone();
        asked.header.id = id;
        handle.keep_local(&asked, address(&asked, ttl, OLD))
    };
    let first = keep(1, 300);
    handle.vouch(&first, 7);
    let sent = |days: u64| handle.sent(&request, 7, Duration::from_secs(days * 86_400));
    assert_eq!(sent(700).unwrap().answers[0].ttl, 300);
    assert_eq!(keep(2, 300).ticket(), first.ticket());
    assert!(sent(0).is_some());

    assert_ne!(keep(3, 60).ticket(), first.ticket());
    assert!(sent(0).is_none(), "바뀌기 전의 승인이 새 답에 남았습니다");
    let stored = handle.stored_outcome(&request).unwrap();
    assert_eq!(stored.into_response().unwrap().answers[0].ttl, 60);
}

#[test]
fn a_cache_of_failures_alone_keeps_no_local_answer() {
    let handle = CacheHandle {
        positive: false,
        ..handle()
    };
    let request = query("nas.example.test");
    let answer = handle.keep_local(&request, address(&request, 300, OLD));
    assert!(matches!(answer, ResolveOutcome::Response(_)));
    assert!(handle.stored_outcome(&request).is_none());
}

#[test]
fn a_shared_entry_is_not_made_anew_for_each_hit() {
    let handle = handle();
    let request = query("shared.example.test");
    let kept = handle.keep(handle.epoch(), &request, answered(&request, 300));
    let at = |ticket| std::ptr::from_ref::<Entry>(&handle.cache.find_again(ticket).unwrap());
    let stored = handle.stored_outcome(&request).unwrap();
    assert_eq!(at(kept.ticket().unwrap()), at(stored.ticket().unwrap()));
}

#[test]
fn a_space_sees_only_what_was_stored_in_it() {
    let first = handle();
    let second = first.apart();
    let spaces = [&first, &second, &second.apart()];
    let request = query("same.example");
    let lifetimes = || spaces.map(|space| space.remaining_secs(&request));
    assert_eq!(lifetimes(), [None; 3]);
    for (ttl, space) in (10..).zip(spaces) {
        let kept = space.keep(space.epoch(), &request, answered(&request, ttl));
        space.vouch(&kept, 7);
    }
    assert_eq!(lifetimes(), [Some(10), Some(11), Some(12)]);
    assert_eq!(second.clone().remaining_secs(&request), Some(11));
    let sent = |space: &CacheHandle| space.sent(&request, 7, Duration::ZERO);
    assert_eq!(
        spaces.map(|space| sent(space).unwrap().answers[0].ttl),
        [10, 11, 12]
    );
    assert_eq!(second.clear(), 3, "비우기는 모든 공간의 답을 지워야 합니다");
    assert_eq!(lifetimes(), [None; 3]);
}

#[test]
fn equal_keys_of_different_spaces_never_share_a_digest() {
    let first = handle();
    let digests: std::collections::HashSet<Digest> = (0..100_000)
        .map(|_| first.apart().hashed([0u8; 16]).hash_value() as Digest)
        .collect();
    assert_eq!(digests.len(), 100_000);
}
