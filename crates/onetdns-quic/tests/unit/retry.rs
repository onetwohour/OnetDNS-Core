use super::*;
use crate::testing::build_retry;

impl RetryKey {
    pub(crate) fn issue(&self, ip: IpAddr, odcid: &[u8], retry_scid: &[u8], now: u64) -> Vec<u8> {
        let mut token = Vec::new();
        self.write_token(&mut token, ip, odcid, retry_scid, now);
        token
    }
}

#[test]
fn rfc9001_a4_retry_integrity_vector() {
    let odcid: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let packet: Vec<u8> = vec![
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
        0x74, 0x6f, 0x6b, 0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58,
        0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
    ];
    assert!(
        verify_integrity(&odcid, &packet),
        "RFC 9001 A.4 벡터 불일치: 태그 계산이 표준과 다르면 상호운용이 조용히 깨진다"
    );
}

#[test]
fn token_binds_ip_cid_time_and_authentication() {
    let key = RetryKey::generate();
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let token = key.issue(ip, b"original", b"retrycid", 100);
    assert_eq!(
        key.validate(&token, ip, b"retrycid", 100),
        Cid::new(b"original")
    );
    assert!(key
        .validate(&token, "192.0.2.11".parse().unwrap(), b"retrycid", 100)
        .is_none());
    assert!(key.validate(&token, ip, b"othercid", 100).is_none());
    assert!(key.validate(&token, ip, b"retrycid", 101).is_none());
    assert!(RetryKey::generate()
        .validate(&token, ip, b"retrycid", 100)
        .is_none());
    let mut forged = token;
    forged[3] ^= 1;
    assert!(key.validate(&forged, ip, b"retrycid", 100).is_none());
}

#[test]
fn a_retry_written_in_place_carries_an_issued_token_and_allocates_nothing() {
    let key = RetryKey::generate();
    let ip: IpAddr = "2001:db8::1".parse().unwrap();
    let header = InitialHeader {
        dcid: &[0xd; 20],
        scid: &[0x5; 20],
        token: &[],
    };
    let mut out = vec![0xee; 3];
    key.write_retry(&mut out, &header, ip, &[0x7; 20], 100);
    let token = key.issue(ip, header.dcid, &[0x7; 20], 100);
    assert_eq!(
        out,
        build_retry(header.dcid, header.scid, &[0x7; 20], &token)
    );
    assert!(verify_integrity(header.dcid, &out));
    assert_eq!(
        onetdns_core::test_alloc::peak(|| {
            key.write_retry(&mut out, &header, ip, &[0x7; 20], 101);
        }),
        0,
        "Retry 를 만드는 데 할당했습니다"
    );
}

#[test]
fn retry_packet_integrity_binds_original_destination_cid() {
    let mut packet = build_retry(b"original", b"client", b"server", b"token");
    assert!(verify_integrity(b"original", &packet));
    assert!(!verify_integrity(b"different", &packet));
    packet[8] ^= 1;
    assert!(!verify_integrity(b"original", &packet));
}

#[test]
fn initial_header_accepts_zero_length_source_connection_id() {
    let mut packet = vec![0xc0];
    packet.extend_from_slice(&VERSION_1.to_be_bytes());
    packet.push(8);
    packet.extend_from_slice(b"ORIGDCID");
    packet.push(0);
    packet.push(0);
    packet.extend_from_slice(&[0u8; 32]);

    let header = parse_initial_header(&packet).expect("길이 0인 출발지 식별자");
    assert_eq!(header.dcid, b"ORIGDCID");
    assert!(header.scid.is_empty());
    assert!(header.token.is_empty());

    let retry = build_retry(header.dcid, header.scid, b"RETRYCID", b"token");
    assert!(verify_integrity(b"ORIGDCID", &retry));
}
