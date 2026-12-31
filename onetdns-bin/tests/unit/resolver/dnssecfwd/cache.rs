use onetdns_core::test_alloc::kept_blocks;

use super::*;
use crate::resolver::testing::{over, wait};

impl SignedTree {
    fn verdict_at(&self, layer: &ForwardValidateLayer, response: &Message, now: u32) -> Verdict {
        let below =
            async |request: &Message| ResolveOutcome::Response(self.resolve(request).unwrap());
        let mut validation = Validation {
            layer,
            below: &below,
            now,
            budget: layer.budget(),
        };
        wait(async |_| validation.verdict_for(response).await)
    }

    fn chain_at(&self, layer: &ForwardValidateLayer, to: &str, now: u32) -> Option<ChainVerdict> {
        let below =
            async |request: &Message| ResolveOutcome::Response(self.resolve(request).unwrap());
        let mut validation = Validation {
            layer,
            below: &below,
            now,
            budget: layer.budget(),
        };
        wait(async |_| validation.chain_to(&name(to)).await)
    }
}

#[test]
fn a_kept_chain_counts_what_it_holds() {
    for keys in 0..3 {
        let chain = || CachedChain {
            verdict: ChainVerdict::Secure {
                keys: (0..keys)
                    .map(|_| Dnskey::parse(&[0; 68]).unwrap())
                    .collect(),
                apex: name("signed.com"),
            },
            expires: 0,
            anchor_tag: 0,
        };
        assert_eq!(chain().heap_bytes(), kept_blocks(chain), "{keys}");
    }
}

#[test]
fn a_cached_chain_ends_with_its_expiry_or_its_anchors() {
    let tree = SignedTree::new();
    let anchors = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(vec![tree
        .anchor
        .clone()])));
    let layer = over(
        tree.clone(),
        ForwardValidateLayer::new(anchors.clone(), strict_policy()),
    );
    let host = "a.b.c.d.e.deep.signed.com";
    tree.answer(
        host,
        RecordType::A,
        ResponseCode::NoError,
        SignedTree::signed_rrset(tree.zone("signed.com"), &name(host), RecordType::A),
        Vec::new(),
    );
    authenticated(layer.resolve_outcome(&do_query(host, RecordType::A)));
    assert!(passed_unsigned(
        &layer.resolve_outcome(&a_query("a.example.com"))
    ));
    tree.take_asked();

    let now = onetdns_core::unix_now() as u32;
    let root_keys = onetdns_dnssec::cache_lifetime(&tree.zones[0].1, now, |owner, rtype| {
        rtype == RecordType::DNSKEY && owner.is_root()
    });
    let later = now + root_keys.unwrap() + 1;
    let response = tree.resolve(&do_query(host, RecordType::A)).unwrap();
    tree.take_asked();
    assert!(matches!(
        tree.verdict_at(&layer, &response, later),
        Verdict::Secure { .. }
    ));
    assert_eq!(
        tree.take_asked(),
        asked(&[
            ("", RecordType::DNSKEY),
            ("com", RecordType::DS),
            ("com", RecordType::DNSKEY),
            ("signed.com", RecordType::DS),
            ("signed.com", RecordType::DNSKEY),
        ]),
        "만료된 키를 캐시에서 빌려 썼습니다"
    );
    assert!(matches!(
        tree.chain_at(&layer, "b.example.com", later),
        Some(ChainVerdict::Insecure)
    ));
    assert_eq!(
        tree.take_asked(),
        asked(&[("example.com", RecordType::DS)]),
        "만료된 체인에서 탐색을 이어 갔습니다"
    );

    let other = onetdns_dnssec::sign::ZoneSigner::generate(Name::root(), [99; 32]);
    anchors.store(Arc::new(vec![other.ds().unwrap()]));
    assert!(
        bogus(&layer.resolve_outcome(&do_query(host, RecordType::A))),
        "바뀐 앵커와 맞지 않는 키를 캐시에서 빌려 썼습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[(host, RecordType::A), ("", RecordType::DNSKEY)])
    );
    assert!(
        bogus(&layer.resolve_outcome(&a_query("c.example.com"))),
        "바뀐 앵커와 맞지 않는 체인에서 탐색을 이어 갔습니다"
    );
    assert_eq!(
        tree.take_asked(),
        asked(&[("c.example.com", RecordType::A), ("", RecordType::DNSKEY)])
    );
}

#[test]
fn a_zone_is_trusted_as_long_as_the_ds_that_leads_to_it() {
    let tree = SignedTree::new();
    let mut ds = SignedTree::signed_rrset(tree.zone("com"), &name("signed.com"), RecordType::DS);
    for record in &mut ds {
        record.ttl = 100;
    }
    tree.answer(
        "signed.com",
        RecordType::DS,
        ResponseCode::NoError,
        ds,
        Vec::new(),
    );
    let host = "www.signed.com";
    tree.answer(
        host,
        RecordType::A,
        ResponseCode::NoError,
        SignedTree::signed_rrset(tree.zone("signed.com"), &name(host), RecordType::A),
        Vec::new(),
    );
    let layer = tree.layer();
    authenticated(layer.resolve_outcome(&do_query(host, RecordType::A)));
    let now = onetdns_core::unix_now() as u32;
    let response = tree.resolve(&do_query(host, RecordType::A)).unwrap();
    tree.take_asked();
    tree.verdict_at(&layer, &response, now + 50);
    assert_eq!(
        tree.take_asked(),
        asked(&[]),
        "판정을 DS 보다 먼저 버렸습니다"
    );
    tree.verdict_at(&layer, &response, now + 101);
    assert!(
        tree.take_asked()
            .contains(&("signed.com".to_string(), RecordType::DS)),
        "DS 의 TTL 이 끝난 뒤에도 그 아래 영역의 키를 믿었습니다"
    );
}

#[test]
fn an_unsigned_delegation_is_trusted_as_long_as_its_denial_or_max_ttl() {
    let tree = SignedTree::new();
    let denial = SignedTree::signed_rrset(tree.zone("com"), &name("example.com"), RecordType::NSEC);
    let start = onetdns_core::unix_now() as u32;
    let lifetime = onetdns_dnssec::cache_lifetime(&denial, start, |_, _| true).unwrap();
    let response = tree.resolve(&a_query("a.example.com")).unwrap();
    for (max_ttl, ends) in [
        (strict_policy().max_ttl, lifetime),
        (lifetime / 2, lifetime / 2),
    ] {
        let layer = tree.layer_with(ForwardValidationPolicy {
            max_ttl,
            ..strict_policy()
        });
        assert!(passed_unsigned(
            &layer.resolve_outcome(&a_query("a.example.com"))
        ));
        let now = onetdns_core::unix_now() as u32;
        tree.take_asked();
        tree.verdict_at(&layer, &response, now + ends / 2);
        assert_eq!(
            tree.take_asked(),
            asked(&[]),
            "판정을 수명보다 먼저 버렸습니다"
        );
        tree.verdict_at(&layer, &response, now + ends + 1);
        assert!(
            tree.take_asked()
                .contains(&("example.com".to_string(), RecordType::DS)),
            "max_ttl {max_ttl}: 수명이 끝난 판정을 썼습니다"
        );
    }
}
