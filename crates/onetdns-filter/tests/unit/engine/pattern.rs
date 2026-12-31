use onetdns_core::{BlockResponse, ClientInfo, FilterEngine, FilterVerdict};
use onetdns_proto::RecordType;

use super::*;
use crate::engine::testing::{client, name, rule_hits};
use crate::engine::BlockEngine;

fn engine(list: &str) -> BlockEngine {
    crate::build_from_str(list, "", BlockResponse::NxDomain).with_hit_tracking(true)
}

fn blocked(engine: &BlockEngine, asked: &str) -> bool {
    let verdict = engine.verdict(&name(asked), RecordType::A, &client());
    matches!(verdict, FilterVerdict::Block(_))
}

#[test]
fn a_refused_rule_is_reported_and_leaves_the_others_working() {
    let engine = engine(
        "/^ads\\./\n/^a{999999999}/\n@@/(/\n/^trk\\./$client=127.0.0.1\n/[/$client=127.0.0.1\n",
    );
    let report = engine.load_report();
    assert_eq!((report.rules_total, report.rules_skipped), (5, 3));
    assert_eq!(report.invalid_regex, 3);
    assert_eq!((engine.block_count(), engine.allow_count()), (1, 0));
    let rules: u64 = engine.source_stats().iter().map(|stat| stat.rules).sum();
    assert_eq!(rules, 1);

    assert!(blocked(&engine, "ads.test."));
    assert!(blocked(&engine, "trk.test."));
    assert!(!blocked(&engine, "aaaa.test."));
    assert_eq!(rule_hits(&engine), [("/^ads\\./".to_string(), 1)]);
}

#[test]
fn a_client_rule_with_a_regex_keeps_its_conditions_next_to_plain_ones() {
    let engine = engine(
        "/^x\\./\n/cam/$client=10.0.0.0/8\n@@/^cam1\\./$client=10.0.0.0/8\n\
         /cam/$client=~10.0.0.0/8,denyallow=ok.test\n",
    );
    let ask = |asked: &str, ip: &str| {
        let client = ClientInfo {
            source_ip: ip.parse().unwrap(),
            ..client()
        };
        let verdict = engine.verdict(&name(asked), RecordType::A, &client);
        matches!(verdict, FilterVerdict::Block(_))
    };
    assert!(ask("cam2.test.", "10.0.0.1"));
    assert!(!ask("cam1.test.", "10.0.0.1"));
    assert!(ask("cam1.test.", "192.0.2.1"));
    assert!(!ask("cam1.ok.test.", "192.0.2.1"));
    assert!(ask("x.test.", "192.0.2.1"));
    assert!(!ask("y.test.", "10.0.0.1"));
}

#[test]
fn an_exception_lifts_the_rewrites_of_its_value_only() {
    let engine = engine(
        "/^a/$dnsrewrite=192.0.2.1\n/^a/$dnsrewrite=192.0.2.2\n/^nx/$dnsrewrite=NXDOMAIN\n\
         ||nx.test^$dnsrewrite=NXDOMAIN\n@@/^a1/$dnsrewrite=192.0.2.1\n@@/^a2/$dnsrewrite\n\
         @@/^nx1/$dnsrewrite=NXDOMAIN\n@@/^nx2/$dnsrewrite=REFUSED\n",
    );
    let target = |asked: &str| {
        let verdict = engine.verdict(&name(asked), RecordType::A, &client());
        match verdict {
            FilterVerdict::Rewrite(target) => format!("{target:?}"),
            other => format!("{other:?}"),
        }
    };
    assert!(target("a0.test.").contains("192.0.2.1"));
    assert!(target("a1.test.").contains("192.0.2.2"));
    assert_eq!(target("a2.test."), "Allow");
    assert!(!blocked(&engine, "nx1.test."));
    assert!(!blocked(&engine, "nx1.nx.test."));
    assert!(blocked(&engine, "nx2.test."));
}

#[test]
fn types_are_matched_as_one_set() {
    let only = TypeSet::Only(vec![RecordType::A, RecordType::TXT]);
    let except = TypeSet::Except(vec![RecordType::A, RecordType::TXT]);
    for (rtype, listed) in [
        (RecordType::A, true),
        (RecordType::TXT, true),
        (RecordType::MX, false),
    ] {
        assert_eq!(only.contains(rtype), listed);
        assert_eq!(except.contains(rtype), !listed);
    }
    let engine =
        engine("/^svc/$dnstype=TXT|A\n/^svc/$dnstype=A|TXT,badfilter\n/^t/$dnstype=TXT|A\n");
    assert!(!blocked(&engine, "svc.test."));
    assert!(blocked(&engine, "t.test."));
    assert_eq!(engine.block_count(), 1);
}
