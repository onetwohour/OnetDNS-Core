use super::*;

use onetdns_core::{canonical_client_id, BlockResponse, FilterVerdict};
use onetdns_proto::RecordType;

use crate::engine::testing::{client, name};

/// A policy known by its one tag.
fn policy(tag: &str, nets: Vec<IpNet>, ids: Vec<String>) -> ClientPolicy {
    ClientPolicy::with_options(nets, ids, vec![tag.to_string()], &[], &[], false, None)
}

fn nets(list: &[&str]) -> Vec<IpNet> {
    list.iter().map(|net| net.parse().unwrap()).collect()
}

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|id| id.to_string()).collect()
}

fn asking<'a>(address: &str, id: Option<&'a str>) -> ClientInfo<'a> {
    ClientInfo {
        source_ip: address.parse().unwrap(),
        client_id: id.map(Into::into),
        ..client()
    }
}

fn tag(found: Option<&ClientPolicy>) -> Option<&str> {
    found.map(|policy| policy.tags()[0].as_str())
}

#[test]
/// The query log shows which client entry a query matched and what matched it.
fn a_match_names_its_entry_and_what_matched_it() {
    let policies = ClientPolicies::new(vec![
        policy("kids", nets(&["192.0.2.0/24"]), ids(&["tv"])).named("Kids")
    ]);
    let matched = |address: &str, id: Option<&str>| {
        let (policy, source) = policies.find(&asking(address, id))?;
        Some((policy.name.clone(), source))
    };
    assert_eq!(
        matched("192.0.2.1", None),
        Some(("Kids".into(), ClientSource::Address))
    );
    assert_eq!(
        matched("198.51.100.1", Some("tv")),
        Some(("Kids".into(), ClientSource::Certificate))
    );
}

#[test]
fn a_listed_token_is_known_and_credited_as_a_token() {
    let identity =
        onetdns_core::token::TokenIdentity::of("000102030405060708090a0b0c0d0e0f").unwrap();
    let engine = crate::build_from_str("", "", BlockResponse::NxDomain).with_clients(vec![policy(
        "kids",
        vec![],
        ids(&[&identity.as_str().to_ascii_uppercase()]),
    )
    .named("Kids")]);
    assert!(
        engine.lists_client_id(identity.as_str()),
        "대문자로 적은 토큰 신원도 나열한 것으로 봐야 합니다"
    );
    let other = onetdns_core::token::TokenIdentity::of("f0e0d0c0b0a090807060504030201000").unwrap();
    assert!(!engine.lists_client_id(other.as_str()));
    assert_eq!(
        engine
            .client(asking("198.51.100.1", Some(identity.as_str())))
            .profile(),
        Some(("Kids", ClientSource::Token))
    );
}

#[test]
fn the_first_listed_policy_wins_by_address_or_id() {
    let policies = ClientPolicies::new(vec![
        policy("wide", nets(&["10.1.0.0/16"]), ids(&[])),
        policy("narrow", nets(&["10.1.2.0/24"]), ids(&["Kids"])),
        policy(
            "later",
            nets(&["192.0.2.0/24"]),
            ids(&["kids", "TV", "AA-BB-CC-DD-EE-0F"]),
        ),
    ]);
    let found = |address: &str, id: Option<&str>| {
        tag(policies
            .find(&asking(address, id))
            .map(|(policy, _)| policy))
    };

    assert_eq!(
        found("10.1.2.3", None),
        Some("wide"),
        "접두사 길이가 아니라 목록 순서로 골라야 합니다"
    );
    assert_eq!(
        found("192.0.2.1", Some("kids")),
        Some("narrow"),
        "id 로 맞은 앞 정책이 주소로 맞은 뒤 정책보다 앞서야 합니다"
    );
    assert_eq!(found("198.51.100.1", Some("kids")), Some("narrow"));
    assert_eq!(
        found("198.51.100.1", Some("tv")),
        Some("later"),
        "대문자로 적은 ID 도 질의의 ID 와 맞아야 합니다"
    );
    assert_eq!(
        found("198.51.100.1", Some("aa:bb:cc:dd:ee:0f")),
        Some("later"),
        "하이픈으로 적은 MAC 도 이웃 표의 주소와 맞아야 합니다"
    );
    assert_eq!(found("198.51.100.1", Some("tv2")), None);
    assert_eq!(found("198.51.100.1", None), None);
}

/// Picks the same small spaces of addresses, networks, and IDs over and over, so policies overlap.
struct Picker(u64);

impl Picker {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    fn address(&mut self) -> String {
        if self.below(4) == 0 {
            format!("2001:db8:{:x}::{:x}", self.below(3), self.below(3))
        } else {
            format!("10.{}.{}.{}", self.below(3), self.below(3), self.below(3))
        }
    }

    fn net(&mut self) -> IpNet {
        let address = self.address();
        let prefixes = if address.contains(':') {
            [0, 32, 48, 128]
        } else {
            [8, 16, 24, 32]
        };
        let prefix = prefixes[self.below(4)];
        format!("{address}/{prefix}").parse().unwrap()
    }

    /// One of a few IDs, a hardware address among them, each ASCII letter in either case.
    fn id(&mut self) -> String {
        let id = ["kids", "Guest-1", "tv", "ÄÖ-x", "lab", "aa-bb:cc-dd:ee-0f"][self.below(6)];
        id.chars()
            .map(|c| {
                if self.below(2) == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    }
}

/// The first policy whose IDs name the client or whose networks hold the address, by a scan.
fn scanned<'a>(
    list: &'a [ClientPolicy],
    client: &ClientInfo,
) -> Option<(&'a ClientPolicy, ClientSource)> {
    list.iter().find_map(|policy| {
        let named = client.client_id.filter(|id| {
            policy
                .ids
                .iter()
                .any(|known| canonical_client_id(known) == **id)
        });
        match named {
            Some(id) => Some((policy, id.source())),
            None => policy
                .nets
                .iter()
                .any(|net| net.contains(&client.source_ip))
                .then_some((policy, ClientSource::Address)),
        }
    })
}

#[test]
fn indexed_lookup_agrees_with_a_scan_of_the_list() {
    let mut pick = Picker(0x2545_f491_4f6c_dd1d);
    let list = (0..60)
        .map(|at| {
            let nets = (0..pick.below(3)).map(|_| pick.net()).collect();
            let ids = (0..pick.below(2)).map(|_| pick.id()).collect();
            policy(&format!("p{at}"), nets, ids)
        })
        .collect();
    let policies = ClientPolicies::new(list);

    for _ in 0..3_000 {
        let address = pick.address();
        let id = (pick.below(2) == 0).then(|| canonical_client_id(&pick.id()));
        let client = asking(&address, id.as_deref());
        assert_eq!(
            policies
                .find(&client)
                .map(|(policy, source)| (tag(Some(policy)), source)),
            scanned(&policies.list, &client).map(|(policy, source)| (tag(Some(policy)), source)),
            "{client:?}"
        );
    }
}

#[test]
fn a_bound_client_takes_every_setting_from_the_policy_it_matches_first() {
    let engine = BlockEngine::empty(BlockResponse::NxDomain).with_clients(vec![
        ClientPolicy::with_options(
            nets(&["10.0.0.0/8"]),
            vec![],
            vec![],
            &["ads.test".to_string()],
            &[],
            false,
            Some(true),
        )
        .with_log_flags(true, false),
        ClientPolicy::with_options(
            nets(&["10.0.0.5/32"]),
            vec![],
            vec![],
            &[],
            &[],
            false,
            Some(false),
        )
        .with_log_flags(false, true),
    ]);
    let ad = name("x.ads.test");

    let listed = engine.client(asking("10.0.0.5", None));
    assert!(matches!(
        listed.verdict(&ad, RecordType::A),
        FilterVerdict::Block(_)
    ));
    assert_eq!(listed.safe_search(), Some(true));
    assert_eq!(
        listed.log_stat(),
        (false, true),
        "질의 기록에서는 빠지고 통계에는 남아야 합니다"
    );

    let unlisted = engine.client(asking("192.0.2.1", None));
    assert!(matches!(
        unlisted.verdict(&ad, RecordType::A),
        FilterVerdict::Allow
    ));
    assert_eq!(
        unlisted.safe_search(),
        None,
        "정책이 없는 클라이언트는 전역 설정을 따라야 합니다"
    );
    assert_eq!(unlisted.log_stat(), (true, true));
}
