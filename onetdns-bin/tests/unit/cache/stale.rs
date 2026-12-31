use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::poll::Poller;
use onetdns_core::upstream::Pool;
use onetdns_core::FilterVerdict;
use onetdns_proto::{Name, RData};
use onetdns_runtime::LaneDisposition;

use super::*;
use crate::cache::testing::*;
use crate::cache::CacheLayer;
use crate::native::backend::Resolver;
use crate::native::testing::{server_over, TestLane};
use crate::native::ResolveOutcome;
use crate::resolver::testing::{over, Over};

const TTL: u32 = 10;
const RULES: StaleRules = StaleRules {
    window_secs: 60,
    reply_ttl: 30,
    failures_restart_window: false,
    patience: None,
};
const PATIENCES: [Option<Duration>; 3] = [None, Some(Duration::from_secs(5)), Some(Duration::ZERO)];

fn said(request: &Message, rcode: ResponseCode) -> ResolveOutcome {
    ResolveOutcome::Response(reply(request, rcode.0, false, Default::default()))
}

fn servfail(request: &Message) -> ResolveOutcome {
    said(request, ResponseCode::ServFail)
}

fn refused(request: &Message) -> ResolveOutcome {
    said(request, ResponseCode::Refused)
}

fn no_name(request: &Message) -> ResolveOutcome {
    said(request, ResponseCode::NXDomain)
}

fn no_data(request: &Message) -> ResolveOutcome {
    said(request, ResponseCode::NoError)
}

fn ruled(request: &Message) -> ResolveOutcome {
    ResolveOutcome::NsRule(address(request, 300, NEW), FilterVerdict::Drop)
}

fn caching(upstream: Arc<Upstream>, rules: StaleRules) -> Over<CacheLayer> {
    let cache = CacheLayer::new(1024, 1, 0, 86_400, 0, 86_400);
    over(upstream, cache.with_renewal(None, Some(rules)))
}

fn keep_old(layer: &CacheLayer, request: &Message, over: u64) {
    let age = Duration::from_secs(u64::from(TTL) + over);
    keep(layer, request, address(request, TTL, OLD), age);
}

#[test]
fn a_failure_gets_the_stale_answer_however_long_queries_wait() {
    let failures: [(&str, Say); 3] = [
        ("no answer", no_answer),
        ("SERVFAIL", servfail),
        ("REFUSED", refused),
    ];
    for (failure, say) in failures {
        for patience in PATIENCES {
            let layer = caching(Upstream::new(say), StaleRules { patience, ..RULES });
            let mut request = query("failed.example");
            keep_old(&layer, &request, 1);
            request.header.id = 99;

            let case = format!("{failure}, patience={patience:?}");
            let ResolveOutcome::Stale(stale) = layer.resolve_outcome(&request) else {
                panic!("{case}: 오래된 답을 내지 않았습니다");
            };
            assert_eq!(addresses(&stale), [OLD], "{case}");
            assert_eq!(stale.header.id, 99, "{case}");
            assert_eq!(stale.answers[0].ttl, 30, "{case}");
            let edns = Edns::from_record(stale.opt().unwrap()).unwrap();
            assert_eq!(edns.ede().unwrap().0, ede_code::STALE_ANSWER, "{case}");
        }
    }
}

#[test]
fn a_stale_answer_never_claims_to_be_validated() {
    let layer = caching(Upstream::new(no_answer), RULES);
    let request = query("signed.example");
    let name = "signed.example";
    let signature = rrsig(name, RecordType::A, TTL, 3600);
    let mut answer = address(&request, TTL, OLD);
    answer.header.authentic_data = true;
    answer.answers.push(signature);
    let handle = layer.handle();
    let mut answer = ResolveOutcome::Response(answer);
    handle.keep(handle.epoch(), &request, &mut answer);
    let fresh = layer.resolve(&request).unwrap();
    assert!(fresh.header.authentic_data, "대조군이 무효입니다");

    layer.backdate(&request, Duration::from_secs(u64::from(TTL)));
    let stale = layer.resolve(&request).unwrap();
    assert_eq!(addresses(&stale), [OLD]);
    assert!(!stale.header.authentic_data);
}

#[test]
fn an_answer_past_its_window_is_gone() {
    for patience in PATIENCES {
        let layer = caching(Upstream::new(no_answer), StaleRules { patience, ..RULES });
        let request = query("closed.example");
        keep_old(&layer, &request, RULES.window_secs);

        let outcome = layer.resolve_outcome(&request);
        assert!(
            matches!(outcome, ResolveOutcome::Failure(_)),
            "patience={patience:?}: 창이 닫힌 답을 냈습니다"
        );
        assert!(
            layer.handle().remembers_failure(&request),
            "patience={patience:?}: 창이 닫힌 답 때문에 실패를 기억하지 못했습니다"
        );
    }
}

#[test]
fn a_window_too_long_to_count_keeps_every_record() {
    let rules = StaleRules {
        window_secs: u64::MAX,
        failures_restart_window: true,
        ..RULES
    };
    let layer = caching(Upstream::new(no_answer), rules);
    let request = query("long.example");
    let mut answer = address(&request, 1, OLD);
    answer.answers.push(rec("long.example", 5));
    keep(&layer, &request, answer, Duration::from_secs(20));

    let stale = layer.resolve(&request).unwrap();
    assert_eq!(stale.answers.len(), 2);
}

#[test]
fn a_stale_answer_lasts_at_least_a_second() {
    let rules = StaleRules {
        reply_ttl: 0,
        ..RULES
    };
    let layer = caching(Upstream::new(no_answer), rules);
    let request = query("zero.example");
    keep_old(&layer, &request, 0);
    assert_eq!(layer.resolve(&request).unwrap().answers[0].ttl, 1);
}

#[test]
fn a_record_past_its_own_window_does_not_come_back() {
    for failures_restart_window in [false, true] {
        let rules = StaleRules {
            failures_restart_window,
            ..RULES
        };
        let layer = caching(Upstream::new(no_answer), rules);
        let request = query("glue.example");
        let mut answer = address(&request, 100, OLD);
        answer.additionals = vec![rec("ns1.glue.example", 1), rec("ns2.glue.example", 60)];
        keep(&layer, &request, answer, Duration::from_secs(100));

        let stale = layer.resolve(&request).unwrap();
        assert_eq!(addresses(&stale), [OLD]);
        let glue: Vec<_> = stale
            .additionals
            .iter()
            .filter(|record| record.rtype == RecordType::A)
            .map(|record| record.name.to_ascii_lower())
            .collect();
        assert_eq!(
            glue,
            ["ns2.glue.example"],
            "failures_restart_window={failures_restart_window}: TTL 1초와 창 60초를 모두 지난 레코드가 다시 나왔습니다"
        );
    }
}

#[test]
fn a_failure_starts_the_window_over_only_when_asked_to() {
    for failures_restart_window in [false, true] {
        let rules = StaleRules {
            window_secs: 5,
            failures_restart_window,
            ..RULES
        };
        let layer = caching(Upstream::new(no_answer), rules);
        let request = query("again.example");
        keep_old(&layer, &request, 4);
        assert_eq!(addresses(&layer.resolve(&request).unwrap()), [OLD]);

        layer.backdate(&request, Duration::from_secs(u64::from(TTL) + 5 + 4));
        assert_eq!(
            layer.resolve(&request).is_some(),
            failures_restart_window,
            "failures_restart_window={failures_restart_window}"
        );
    }
}

#[test]
fn a_denial_or_an_answer_with_a_rule_ends_the_stale_answer() {
    let answers: [(&str, Say); 3] = [
        ("NXDOMAIN", no_name),
        ("no data", no_data),
        ("name server rule", ruled),
    ];
    for (what, say) in answers {
        for patience in PATIENCES {
            let layer = caching(Upstream::new(say), StaleRules { patience, ..RULES });
            let request = query("gone.example");
            keep_old(&layer, &request, 1);

            let case = format!("{what}, patience={patience:?}");
            let outcome = layer.resolve_outcome(&request);
            let stale = matches!(outcome, ResolveOutcome::Stale(_));
            assert_eq!(stale, patience == Some(Duration::ZERO), "{case}");
            if stale {
                layer.renew(&request);
            }
            assert!(
                !matches!(
                    layer.handle().stored_outcome(&request),
                    Some(ResolveOutcome::Stale(_) | ResolveOutcome::Response(_))
                ),
                "{case}: 오래된 답을 남겼습니다"
            );
            assert!(layer.resolve_outcome(&request).is_renewed(), "{case}");
        }
    }
}

#[test]
fn a_denial_or_an_answer_with_a_rule_never_goes_stale() {
    let request = query("never.example");
    let denied = |rcode: ResponseCode| {
        let end = vec![soa("never.example", TTL, TTL)];
        let sections = [Vec::new(), end, Vec::new()];
        ResolveOutcome::Response(reply(&request, rcode.0, false, sections))
    };
    let ruled = ResolveOutcome::NsRule(address(&request, TTL, OLD), FilterVerdict::Drop);
    let answers = [
        ("NXDOMAIN", denied(ResponseCode::NXDomain)),
        ("no data", denied(ResponseCode::NoError)),
        ("name server rule", ruled),
    ];
    for (what, mut answer) in answers {
        let upstream = Upstream::new(no_answer);
        let layer = caching(upstream.clone(), RULES);
        let handle = layer.handle();
        handle.keep(handle.epoch(), &request, &mut answer);
        assert!(
            handle.stored_outcome(&request).is_some(),
            "{what}: 저장되지 않았습니다"
        );
        layer.backdate(&request, Duration::from_secs(u64::from(TTL)));
        let outcome = layer.resolve_outcome(&request);
        assert!(matches!(outcome, ResolveOutcome::Failure(_)), "{what}");
        layer.resolve_outcome(&request);
        assert_eq!(upstream.calls(), 1, "{what}: 실패를 기억하지 않았습니다");
    }
}

#[test]
fn an_answer_still_good_is_not_given_as_a_stale_one() {
    let layer = caching(Upstream::new(no_answer), RULES);
    let request = query("good.example");
    keep(
        &layer,
        &request,
        address(&request, 300, OLD),
        Duration::ZERO,
    );
    let handle = layer.handle();
    let mut lost = no_answer(&request);
    handle.keep(handle.epoch(), &request, &mut lost);
    assert!(matches!(lost, ResolveOutcome::Failure(_)));
}

#[test]
fn a_failed_renewal_is_tried_again_as_soon_as_it_is_due() {
    let upstream = Upstream::new(no_answer);
    let layer = caching(upstream.clone(), RULES);
    let request = query("due.example");
    keep_old(&layer, &request, 1);
    layer.resolve(&request).unwrap();
    let due = layer.handle().due(&request);
    layer.backdate(&request, Duration::from_secs(due.into()));
    layer.resolve(&request).unwrap();
    assert_eq!(upstream.calls(), 2);
}

#[test]
fn a_cleared_cache_takes_the_stale_answers_with_it() {
    let layer = caching(Upstream::new(no_answer), RULES);
    let request = query("cleared.example");
    keep_old(&layer, &request, 1);
    assert_eq!(addresses(&layer.resolve(&request).unwrap()), [OLD]);
    layer.handle().clear();
    assert!(layer.resolve(&request).is_none());
}

#[test]
fn an_alias_and_what_it_leads_to_go_stale_together() {
    let layer = caching(Upstream::new(no_answer), RULES);
    let request = query("alias.example");
    let target = Name::from_str("target.example").unwrap();
    let alias = Record::new(
        request.questions[0].name.clone(),
        TTL,
        RData::Cname(target.clone()),
    );
    let mut answer = address(&request, TTL, OLD);
    answer.answers[0].name = target;
    answer.answers.insert(0, alias);
    keep(&layer, &request, answer, Duration::from_secs(20));
    assert_eq!(layer.resolve(&request).unwrap().answers.len(), 2);
}

#[test]
fn a_window_that_closes_during_the_wait_leaves_the_query_to_the_new_answer() {
    let answers: [(Say, u64, Option<Ipv4Addr>); 2] =
        [(new_address, 900, Some(NEW)), (no_answer, 400, None)];
    for (say, after, expected) in answers {
        let rules = StaleRules {
            patience: Some(Duration::from_millis(600)),
            ..RULES
        };
        let layer = caching(Upstream::slow(say, Duration::from_millis(after)), rules);
        let request = query("closing.example");
        let closes = Duration::from_secs(u64::from(TTL) + RULES.window_secs);
        let answer = address(&request, TTL, OLD);
        keep(
            &layer,
            &request,
            answer,
            closes - Duration::from_millis(300),
        );

        let response = layer.resolve(&request);
        let answered = response.as_ref().map(|answer| addresses(answer)[0]);
        assert_eq!(answered, expected, "상위가 {after}ms 뒤에 답할 때");
    }
}

#[test]
fn queries_during_a_renewal_wait_for_its_answer() {
    let upstream = Upstream::slow(new_address, Duration::from_millis(300));
    let rules = StaleRules {
        patience: Some(Duration::from_secs(5)),
        ..RULES
    };
    let layer = caching(upstream.clone(), rules);
    let request = query("popular.example");
    keep_old(&layer, &request, 1);

    std::thread::scope(|scope| {
        let asked: Vec<_> = (1..=3)
            .map(|id| {
                let mut request = request.clone();
                request.header.id = id;
                let layer = &layer;
                let asked = scope.spawn(move || layer.resolve(&request).unwrap());
                std::thread::sleep(Duration::from_millis(50));
                asked
            })
            .collect();
        for (id, asked) in (1..).zip(asked) {
            let answer = asked.join().unwrap();
            assert_eq!(answer.header.id, id);
            assert_eq!(addresses(&answer), [NEW], "{id}번째 질의");
        }
    });
    assert_eq!(upstream.calls(), 1, "같은 이름을 두 번 물었습니다");
}

#[test]
fn a_renewal_that_ends_without_a_word_leaves_the_stale_answer() {
    let rules = StaleRules {
        patience: Some(Duration::from_secs(5)),
        ..RULES
    };
    let layer = caching(Upstream::new(new_address), rules);
    let request = query("lost.example");
    keep_old(&layer, &request, 1);
    let lead = layer.lead(&request);
    std::thread::scope(|scope| {
        let asked = scope.spawn(|| layer.resolve_outcome(&request));
        crate::testing::wait_until("질의가 갱신을 기다리지 않았습니다", || {
            layer.followed()
        });
        drop(lead);
        assert!(matches!(asked.join().unwrap(), ResolveOutcome::Stale(_)));
    });
}

#[test]
fn a_lane_gives_the_stale_answer_after_the_wait_and_goes_on_asking() {
    let patience = Duration::from_millis(300);
    let after = Duration::from_millis(1200);
    let upstream = Upstream::slow(new_address, after);
    let rules = StaleRules {
        patience: Some(patience),
        ..RULES
    };
    let layer = caching(upstream.clone(), rules);
    let cache = layer.handle().clone();
    let request = query("slow.example");
    keep_old(&layer, &request, 1);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);

    let asked = Instant::now();
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(addresses(&lane.out.sent[0]), [OLD]);
    let took = asked.elapsed();
    assert!((patience..after).contains(&took), "{took:?}");

    assert_eq!(
        lane.submit(&request),
        LaneDisposition::Respond,
        "이미 늦은 갱신을 처음부터 다시 기다립니다"
    );
    assert_eq!(addresses(&lane.out.sent[1]), [OLD]);

    lane.run_until(|_| {
        cache
            .remaining_secs(&request)
            .is_some_and(|left| left > TTL)
    });
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(addresses(&lane.out.sent[2]), [NEW]);
    assert_eq!(upstream.calls(), 1);
}

#[test]
fn a_full_lane_gives_the_stale_answer_without_the_wait() {
    static NONE_LEFT: Pool = Pool::new(|| 0);
    let rules = StaleRules {
        patience: Some(Duration::from_secs(5)),
        ..RULES
    };
    let layer = caching(Upstream::new(new_address), rules);
    let request = query("crowded.example");
    keep_old(&layer, &request, 1);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(
        lane.submit(&query("other.example")),
        LaneDisposition::Submitted
    );
    lane.net.limit_to(&NONE_LEFT);
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(addresses(&lane.out.sent[0]), [OLD]);
    lane.finish();
}

#[test]
fn without_patience_a_lane_answers_before_it_asks() {
    let upstream = Upstream::slow(new_address, Duration::from_millis(100));
    let rules = StaleRules {
        patience: Some(Duration::ZERO),
        ..RULES
    };
    let layer = caching(upstream.clone(), rules);
    let cache = layer.handle().clone();
    let request = query("first.example");
    keep_old(&layer, &request, 1);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);

    for _ in 0..3 {
        assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    }
    lane.run_until(|_| {
        cache
            .remaining_secs(&request)
            .is_some_and(|left| left > TTL)
    });
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    let sent: Vec<_> = lane.out.sent.iter().flat_map(addresses).collect();
    assert_eq!(sent, [OLD, OLD, OLD, NEW]);
    assert_eq!(upstream.calls(), 1);
}
