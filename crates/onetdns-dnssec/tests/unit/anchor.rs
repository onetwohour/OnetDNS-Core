use super::*;
use crate::sign::ZoneSigner;
use onetdns_proto::{DnsClass, RData};

fn n(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

fn dnskey_rrset(keys: &[Dnskey], signer: &ZoneSigner, zone: &Name, now: u64) -> Vec<Record> {
    let mut recs: Vec<Record> = keys
        .iter()
        .map(|k| Record {
            name: zone.clone(),
            rtype: RecordType::DNSKEY,
            class: DnsClass::IN,
            ttl: 3600,
            rdata: RData::Unknown(48, k.rdata_bytes()),
        })
        .collect();
    let sig = signer.sign_rrset(&recs, now).unwrap();
    recs.push(sig);
    recs
}

#[test]
fn root_trust_anchors_match_iana_ksk_2017_and_2024() {
    let anchors = root_trust_anchors();
    assert_eq!(anchors.len(), 2);
    assert_eq!(anchors[0].key_tag, 20326, "IANA 루트 KSK-2017 key tag");
    assert_eq!(anchors[1].key_tag, 38696, "IANA 루트 KSK-2024 key tag");
    assert_eq!(anchors[0].digest.len(), 32);
    assert_eq!(anchors[1].digest.len(), 32);
    assert_eq!(anchors[0].digest[0], 0xe0);
    assert_eq!(anchors[0].digest[31], 0x8d);
    assert_eq!(anchors[1].digest[0], 0x68);
    assert_eq!(anchors[1].digest[31], 0x16);
}

#[test]
fn new_key_held_down_then_promoted() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [1u8; 32]);
    let k2 = ZoneSigner::generate(zone.clone(), [2u8; 32]);

    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey()], now);
    mgr.hold_down_secs = 1000;
    assert_eq!(mgr.active_ds().len(), 1);

    let rr = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, now);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    assert!(mgr.update(&keys, &sigs, now), "k2 새로 관찰 → 변경");
    assert_eq!(mgr.active_ds().len(), 1, "hold-down 전 k2 미신뢰");

    let later = now + 1001;
    let rr2 = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, later);
    let (keys2, sigs2) = extract_dnskey_rrset(&rr2, &zone);
    mgr.update(&keys2, &sigs2, later);
    assert_eq!(mgr.active_ds().len(), 2, "hold-down 후 k2 신뢰");

    let rr3 = dnskey_rrset(&[k2.dnskey()], &k2, &zone, later);
    let (keys3, sigs3) = extract_dnskey_rrset(&rr3, &zone);
    assert!(
        validate_rrset_in_zone(&keys3, &sigs3, &mgr.valid_keys(), &mgr.zone, later as u32).is_ok()
    );
}

#[test]
/// When a pending key was last seen decides whether its observation stayed continuous, so a
/// restart that lost the time would restart the hold-down.
fn seeing_a_pending_key_again_needs_saving() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [1u8; 32]);
    let k2 = ZoneSigner::generate(zone.clone(), [2u8; 32]);
    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey()], now);
    let rr = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, now);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    mgr.update(&keys, &sigs, now);

    let later = now + 60;
    let rr = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, later);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    assert!(
        mgr.update(&keys, &sigs, later),
        "관찰 시각이 바뀌었는데 저장할 필요가 없다고 했습니다"
    );
}

#[test]
/// Looking again when [`refresh_secs`] says, or after a failed look when [`retry_secs`] says,
/// keeps the observation continuous, also when the TTL is shorter than RFC 5011 lets a
/// resolver look.
fn a_key_seen_on_schedule_completes_hold_down() {
    let zone = n("example.com");
    let start = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [1u8; 32]);
    let k2 = ZoneSigner::generate(zone.clone(), [2u8; 32]);
    for ttl in [3600, 600] {
        let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey()], start);
        mgr.hold_down_secs = 6 * 3600;
        let mut now = start;
        let mut retried = false;
        while mgr.active_ds().len() < 2 {
            assert!(
                now < start + 2 * mgr.hold_down_secs,
                "TTL {ttl}: 일정대로 봤는데 대기가 끝나지 않습니다"
            );
            let rr = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, now);
            let (mut keys, sigs) = extract_dnskey_rrset(&rr, &zone);
            for key in &mut keys {
                key.ttl = ttl;
            }
            assert!(mgr.update(&keys, &sigs, now));
            now += refresh_secs(&keys, &sigs, now);
            if !retried {
                retried = true;
                now += retry_secs(&keys);
            }
        }
    }
}

#[test]
fn revoked_key_removed() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [3u8; 32]);
    let k2 = ZoneSigner::generate(zone.clone(), [4u8; 32]);

    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey(), k2.dnskey()], now);
    assert_eq!(mgr.active_ds().len(), 2);

    let mut revoked = k1.dnskey();
    revoked.flags |= 0x0080;
    let rr = dnskey_rrset(&[revoked, k2.dnskey()], &k1, &zone, now);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    assert!(mgr.update(&keys, &sigs, now), "k1 revoke → 변경");
    let ds = mgr.active_ds();
    assert_eq!(ds.len(), 1, "k1 제거, k2만 신뢰");
    assert_eq!(ds[0].key_tag, k2.dnskey().key_tag());
}

#[test]
fn revoke_requires_self_signature_not_other_key() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [11u8; 32]);
    let k2 = ZoneSigner::generate(zone.clone(), [12u8; 32]);
    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey(), k2.dnskey()], now);
    assert_eq!(mgr.active_ds().len(), 2);

    let mut revoked_k2 = k2.dnskey();
    revoked_k2.flags |= 0x0080;
    let rr = dnskey_rrset(&[k1.dnskey(), revoked_k2], &k1, &zone, now);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    mgr.update(&keys, &sigs, now);
    assert_eq!(mgr.active_ds().len(), 2, "타 키 서명으로는 폐기 불가");
}

#[test]
fn unsigned_update_ignored() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [5u8; 32]);
    let attacker = ZoneSigner::generate(zone.clone(), [6u8; 32]);
    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey()], now);

    let rr = dnskey_rrset(&[k1.dnskey(), attacker.dnskey()], &attacker, &zone, now);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    assert!(
        !mgr.update(&keys, &sigs, now),
        "검증에 실패했습니다 → 변경 없음"
    );
    assert_eq!(mgr.active_ds().len(), 1, "공격자 키 미추가");
}

#[test]
fn pending_key_gap_restarts_hold_down() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [9u8; 32]);
    let k2 = ZoneSigner::generate(zone.clone(), [10u8; 32]);
    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey()], now);
    mgr.hold_down_secs = 1000;

    let rr = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, now);
    let (keys, sigs) = extract_dnskey_rrset(&rr, &zone);
    mgr.update(&keys, &sigs, now);

    let later = now + 10_000;
    let rr2 = dnskey_rrset(&[k1.dnskey(), k2.dnskey()], &k1, &zone, later);
    let (keys2, sigs2) = extract_dnskey_rrset(&rr2, &zone);
    mgr.update(&keys2, &sigs2, later);
    assert_eq!(mgr.active_ds().len(), 1, "관찰 공백 뒤 즉시 승격 금지");
}

#[test]
fn serialize_roundtrip() {
    let zone = n("example.com");
    let now = 1_700_000_000u64;
    let k1 = ZoneSigner::generate(zone.clone(), [7u8; 32]);
    let mut mgr = AnchorManager::bootstrap(zone.clone(), vec![k1.dnskey()], now);
    mgr.keys.push(ManagedKey {
        key: ZoneSigner::generate(zone.clone(), [8u8; 32]).dnskey(),
        state: KeyState::AddPend { since: now },
        last_seen: now,
    });
    let text = mgr.serialize();
    let restored = AnchorManager::deserialize(&text).expect("역직렬화");
    assert_eq!(restored.keys.len(), 2);
    assert_eq!(restored.active_ds().len(), 1, "Valid만 활성");
    assert_eq!(restored.hold_down_secs, mgr.hold_down_secs);
    assert!(AnchorManager::deserialize(text.trim_start_matches("ONETDNS-ANCHOR\n")).is_none());
    assert!(AnchorManager::deserialize(&text.replacen("hold_down", "removed", 1)).is_none());

    let later: String = text
        .lines()
        .map(|line| {
            if line.starts_with("key ") {
                format!("{line} removed=0\n")
            } else {
                format!("{line}\n")
            }
        })
        .chain(["refreshed 1700000000\n".to_string()])
        .collect();
    assert_eq!(
        AnchorManager::deserialize(&later).map(|state| state.serialize()),
        Some(text.clone()),
        "모르는 줄과 옵션"
    );
    for broken in [
        text.clone() + "zone example.org\n",
        text.replacen("key valid", "key missing", 1),
        text.replacen("\nkey", " extra\nkey", 1),
    ] {
        assert!(AnchorManager::deserialize(&broken).is_none(), "{broken}");
    }
}

#[test]
fn root_zone_state_survives_serialize_roundtrip() {
    let root = Name::root();
    let key = ZoneSigner::generate(root.clone(), [9u8; 32]);
    let mgr = AnchorManager::bootstrap(root.clone(), vec![key.dnskey()], 1_700_000_000);
    let text = mgr.serialize();
    assert!(text.contains("zone ."), "루트는 '.'로 직렬화");
    let restored = AnchorManager::deserialize(&text).expect("루트 상태 역직렬화");
    assert!(restored.zone.is_root());
    assert_eq!(restored.active_ds().len(), 1);
}
