use super::*;

/// AdGuard's published DNSCrypt stamp.
const ADGUARD: &str = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20";

#[test]
fn a_published_dnscrypt_stamp_decodes() {
    let stamp = dnscrypt_upstream(ADGUARD).unwrap();
    assert_eq!(stamp.addr, "94.140.14.14:5443".parse().unwrap());
    assert_eq!(stamp.provider_name, "2.dnscrypt.default.ns1.adguard.com");
    assert_eq!(&stamp.public_key[..4], &[0xd1, 0x2b, 0x47, 0xf2]);
    assert_eq!(stamp.relay, None);
}

#[test]
/// A relay stamp has no properties, only an address, whose port defaults to 443.
fn a_relay_stamp_after_the_server_names_the_route() {
    let routed = |relay: &str| dnscrypt_upstream(&format!("{ADGUARD}#{relay}"));
    assert_eq!(
        routed("sdns://gQ4xOTIuMC4yLjE6NTQ0Mw").unwrap().relay,
        Some("192.0.2.1:5443".parse().unwrap())
    );
    let v6 = routed("sdns://gQ1bMjAwMTpkYjg6OjFd").unwrap();
    assert_eq!(v6.relay, Some("[2001:db8::1]:443".parse().unwrap()));
    assert_eq!(v6.addr, "94.140.14.14:5443".parse().unwrap());

    assert!(routed(ADGUARD).is_none(), "릴레이 자리에 서버 스탬프");
    assert!(
        routed("sdns://gQ4xOTIuMC4yLjE6NTQ0").is_none(),
        "잘린 릴레이"
    );
    assert!(
        routed("sdns://gQtleGFtcGxlLmNvbQ").is_none(),
        "호스트명 릴레이"
    );
    assert!(routed("").is_none(), "빈 릴레이");
}

/// A stamp of `kind` holding `fields` as length-prefixed values, after eight property bytes.
fn stamp(kind: u8, fields: &[&[u8]]) -> String {
    let mut bytes = vec![kind, 0, 0, 0, 0, 0, 0, 0, 0];
    for field in fields {
        bytes.push(field.len() as u8);
        bytes.extend_from_slice(field);
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::from("sdns://");
    for chunk in bytes.chunks(3) {
        let word = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            text.push(char::from(ALPHABET[(word >> (18 - 6 * i) & 63) as usize]));
        }
    }
    text
}

#[test]
fn a_server_stamp_without_a_port_means_443() {
    let parsed = dnscrypt_upstream(&stamp(
        DNSCRYPT,
        &[b"[2001:db8::1]", &[7; 32], b"2.dnscrypt-cert.example."],
    ))
    .unwrap();
    assert_eq!(parsed.addr, "[2001:db8::1]:443".parse().unwrap());
    assert_eq!(parsed.provider_name, "2.dnscrypt-cert.example");
}

#[test]
fn wrong_kinds_and_damaged_stamps_are_refused() {
    let doh = "sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5";
    assert!(dnscrypt_upstream(doh).is_none());
    let good = stamp(
        DNSCRYPT,
        &[b"192.0.2.1", &[7; 32], b"2.dnscrypt-cert.example"],
    );
    assert!(dnscrypt_upstream(&good).is_some());
    assert!(dnscrypt_upstream(&good.replace("sdns://", "https://")).is_none());
    assert!(dnscrypt_upstream(&format!("{good}==")).is_none());
    assert!(
        dnscrypt_upstream(&good[..good.len() - 2]).is_none(),
        "잘린 스탬프"
    );
    for (what, fields) in [
        (
            "호스트명",
            [&b"dns.example"[..], &[7; 32], b"2.dnscrypt-cert.example"],
        ),
        (
            "포트 0",
            [b"192.0.2.1:0", &[7; 32], b"2.dnscrypt-cert.example"],
        ),
        (
            "짧은 키",
            [b"192.0.2.1", &[7; 31], b"2.dnscrypt-cert.example"],
        ),
        ("이름 아님", [b"192.0.2.1", &[7; 32], b"2.dnscrypt cert"]),
    ] {
        assert!(
            dnscrypt_upstream(&stamp(DNSCRYPT, &fields)).is_none(),
            "{what}"
        );
    }
    assert!(dnscrypt_upstream("sdns://AQ").is_none(), "속성 없음");
}
