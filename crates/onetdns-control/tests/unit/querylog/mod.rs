use super::*;
use std::str::FromStr;

#[test]
/// Each parameter lands in its condition, and an empty value counts as not given.
fn search_parameters_become_conditions() {
    let params = format!(
        "q=Ads+Net&domain=Example.COM&client=192.0.2.0%2F24&action=blocked,denied&transport={}\
         &rcode=nxdomain&qtype=aaaa&upstream=Quad9&client_id=&flags=cache_hit,secure\
         &not_flags=truncated&since=1000&until=2000&before=50&limit=20",
        Transport::DoT.name()
    );
    let (query, limit) = LogQuery::from_params(&params).unwrap();
    assert_eq!(limit, 20);
    assert_eq!(query.contains.as_deref(), Some("ads net"));
    assert_eq!(
        query.domain.as_deref(),
        Some(&b"\x07example\x03com\x00"[..])
    );
    assert_eq!(query.client, Some(IpNet::from_str("192.0.2.0/24").unwrap()));
    assert_eq!(
        query.actions,
        1 << Action::Blocked.index() | 1 << Action::Denied.index()
    );
    assert_eq!(query.transports, 1 << Transport::DoT.index());
    assert_eq!(query.rcode, Some(Rcode::from_name("NXDOMAIN")));
    assert_eq!(query.qtype, Some(RecordType::AAAA));
    assert_eq!(query.upstream.as_deref(), Some("quad9"));
    assert_eq!(query.client_id, None, "빈 값을 조건으로 받았다");
    assert_eq!(
        query.flags_set,
        record::flag::CACHE_HIT | record::flag::SECURE
    );
    assert_eq!(query.flags_clear, record::flag::TRUNCATED);
    assert_eq!(
        (query.since_us, query.until_us),
        (Some(1_000_000), Some(2_000_000))
    );
    assert_eq!(query.before, Some(50));
}

#[test]
fn a_client_id_is_searched_in_the_spelling_it_is_logged_in() {
    for (written, logged) in [
        ("AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f"),
        ("MTLS:04AB", "mtls:04ab"),
    ] {
        let (query, _) = LogQuery::from_params(&format!("client_id={written}")).unwrap();
        assert_eq!(query.client_id.as_deref(), Some(logged), "{written}");
    }
}

#[test]
fn bad_search_parameters_are_refused() {
    for params in [
        "nope=1",
        "nope=",
        "limit=0",
        "limit=1001",
        "action=maybe",
        "client=300.1.1.1",
        "q=a&q=b",
        "flags=fast",
        "qtype=nope",
        "qtype=unknown",
        "since=yesterday",
        "q=%zz",
        "profile_by=lease",
    ] {
        assert!(
            LogQuery::from_params(params).is_err(),
            "{params} 를 받아들였다"
        );
    }
    assert_eq!(LogQuery::from_params("").unwrap().1, DEFAULT_LIMIT);
}
