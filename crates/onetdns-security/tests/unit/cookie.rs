use super::*;

#[test]
fn roundtrip_validates() {
    let keeper = CookieKeeper::from_secret(&[7u8; 16]);
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let client = [1u8, 2, 3, 4, 5, 6, 7, 8];

    let resp = keeper.response_cookie(&client, ip);
    let check = keeper.parse_and_validate(&resp, ip).unwrap();
    assert!(check.valid);
    assert_eq!(check.client, client);
}

#[test]
fn client_only_is_invalid() {
    let keeper = CookieKeeper::from_secret(&[9u8; 16]);
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let check = keeper
        .parse_and_validate(&[1, 2, 3, 4, 5, 6, 7, 8], ip)
        .unwrap();
    assert!(!check.valid);
}

#[test]
fn wrong_ip_fails() {
    let keeper = CookieKeeper::from_secret(&[3u8; 16]);
    let client = [8u8, 7, 6, 5, 4, 3, 2, 1];
    let resp = keeper.response_cookie(&client, "10.0.0.1".parse().unwrap());

    let check = keeper
        .parse_and_validate(&resp, "10.0.0.2".parse().unwrap())
        .unwrap();
    assert!(!check.valid);
}

#[test]
fn malformed_rejected() {
    let keeper = CookieKeeper::from_secret(&[0u8; 16]);
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    assert!(keeper.parse_and_validate(&[1, 2, 3], ip).is_none());
}

#[test]
/// A different length or position would stop other implementations that share the secret from
/// accepting our cookies.
fn server_cookie_has_the_interoperable_layout() {
    let keeper = CookieKeeper::from_secret(&[5u8; 16]);
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    let client = [1u8, 2, 3, 4, 5, 6, 7, 8];

    let cookie = keeper.server_cookie_at(&client, ip, 0x1234_5678);
    assert_eq!(cookie.len(), SERVER_COOKIE_LEN);
    assert_eq!(cookie[0], 1, "Version");
    assert_eq!(&cookie[1..4], &[0, 0, 0], "Reserved는 0입니다");
    assert_eq!(
        &cookie[4..8],
        &0x1234_5678u32.to_be_bytes(),
        "Timestamp는 네트워크 바이트 순서입니다"
    );

    let full = keeper.response_cookie(&client, ip);
    assert_eq!(full.len(), 8 + SERVER_COOKIE_LEN, "클라이언트 8 + 서버 16");
    assert_eq!(&full[..8], &client, "클라이언트 쿠키를 그대로 되돌립니다");
}

#[test]
fn server_cookie_matches_rfc9018_appendix_a1() {
    let secret = [
        0xe5, 0xe9, 0x73, 0xe5, 0xa6, 0xb2, 0xa4, 0x3f, 0x48, 0xe7, 0xdc, 0x84, 0x9e, 0x37, 0xbf,
        0xcf,
    ];
    let client = [0x24, 0x64, 0xc4, 0xab, 0xcf, 0x10, 0xc9, 0x57];
    let expected = [
        0x01, 0x00, 0x00, 0x00, 0x5c, 0xf7, 0x9f, 0x11, 0x1f, 0x81, 0x30, 0xc3, 0xee, 0xe2, 0x94,
        0x80,
    ];

    let cookie = CookieKeeper::from_secret(&secret).server_cookie_at(
        &client,
        "198.51.100.100".parse().unwrap(),
        1_559_731_985,
    );
    assert_eq!(cookie, expected);
}

#[test]
fn shared_master_secret_is_stable_across_nodes() {
    let client = [1u8, 3, 5, 7, 9, 11, 13, 15];
    let ip: IpAddr = "2001:db8::53".parse().unwrap();
    let stamp = 1_800_000_000;
    let first = CookieKeeper::from_master_secret(&[0x11; 16]);
    let second = CookieKeeper::from_master_secret(&[0x11; 16]);
    let other = CookieKeeper::from_master_secret(&[0x22; 16]);

    assert_eq!(
        first.server_cookie_at(&client, ip, stamp),
        second.server_cookie_at(&client, ip, stamp)
    );
    assert_ne!(
        first.server_cookie_at(&client, ip, stamp),
        other.server_cookie_at(&client, ip, stamp)
    );
}

#[test]
fn rotating_secret_accepts_the_previous_epoch_at_the_boundary() {
    let keeper = CookieKeeper::from_master_secret(&[0x5a; 16]);
    let ip: IpAddr = "192.0.2.53".parse().unwrap();
    let client = [2u8, 4, 6, 8, 10, 12, 14, 16];
    let boundary = SECRET_EPOCH_SECS * 700;
    let previous_stamp = boundary - 1;
    let current_stamp = boundary;
    let full = |stamp| {
        let mut cookie = client.to_vec();
        cookie.extend_from_slice(&keeper.server_cookie_at(&client, ip, stamp));
        cookie
    };

    assert_ne!(
        keeper.server_cookie_at(&client, ip, previous_stamp)[8..],
        keeper.server_cookie_at(&client, ip, current_stamp)[8..],
        "epoch가 바뀌면 서버 비밀도 바뀝니다"
    );
    assert!(
        keeper
            .parse_and_validate_at(&full(previous_stamp), ip, boundary + 1)
            .unwrap()
            .valid,
        "직전 epoch 쿠키는 수락 구간 안에서 유효합니다"
    );
    assert!(
        keeper
            .parse_and_validate_at(&full(current_stamp), ip, boundary + 1)
            .unwrap()
            .valid
    );
}

#[test]
fn cookie_outside_the_time_window_is_rejected() {
    let keeper = CookieKeeper::from_secret(&[6u8; 16]);
    let ip: IpAddr = "192.0.2.9".parse().unwrap();
    let client = [9u8, 8, 7, 6, 5, 4, 3, 2];
    let now = unix_now();

    let check = |stamp: u32| {
        let mut cookie = client.to_vec();
        cookie.extend_from_slice(&keeper.server_cookie_at(&client, ip, stamp));
        keeper
            .parse_and_validate_at(&cookie, ip, now)
            .unwrap()
            .valid
    };

    assert!(check(now), "지금 만든 것은 유효합니다");
    assert!(check(now - 3000), "한 시간 안은 유효합니다");
    assert!(!check(now - 7200), "두 시간 전은 거부합니다");
    assert!(!check(now + 3600), "한 시간 뒤는 거부합니다");
    assert!(check(now + 60), "1분 앞선 시계는 받아 줍니다");

    // A matching hash with another version is still not ours.
    let mut wrong_version = client.to_vec();
    let mut server = keeper.server_cookie_at(&client, ip, now);
    server[0] = 2;
    wrong_version.extend_from_slice(&server);
    assert!(
        !keeper
            .parse_and_validate_at(&wrong_version, ip, now)
            .unwrap()
            .valid
    );
}
