use super::*;

const CLIENT: [u8; CLIENT_COOKIE_LEN] = [1, 2, 3, 4, 5, 6, 7, 8];

fn address(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn option(server: &[u8]) -> Vec<u8> {
    [&CLIENT[..], server].concat()
}

#[test]
fn a_cookie_is_8_or_16_to_40_octets_long() {
    for len in 0..=64u8 {
        let option: Vec<u8> = (0..len).collect();
        let cookie = Cookie::parse(&option);
        assert_eq!(cookie.is_some(), matches!(len, 8 | 16..=40), "{len}");
        if let Some(Cookie { client, server }) = cookie {
            assert_eq!([&client[..], server].concat(), option);
        }
    }
}

#[test]
fn only_the_cookie_a_client_was_given_is_taken_from_it() {
    let keeper = CookieKeeper::from_secret(&[7; 16]);
    let ip = address("203.0.113.9");
    let issued = |option: &[u8], ip| keeper.issued(&Cookie::parse(option).unwrap(), ip);
    let given = option(&keeper.server_cookie(&CLIENT, ip));
    assert!(issued(&given, ip));
    assert!(!issued(&given, address("203.0.113.10")));
    for at in 0..given.len() {
        let mut changed = given.clone();
        changed[at] ^= 1;
        assert!(!issued(&changed, ip), "{at}");
    }
    let longest = [&given[..], &[0; 16]].concat();
    for len in (16..=MAX_COOKIE_LEN).chain([8]) {
        assert_eq!(issued(&longest[..len], ip), len == given.len(), "{len}");
    }
    let other = CookieKeeper::from_secret(&[8; 16]);
    assert!(!other.issued(&Cookie::parse(&given).unwrap(), ip));
}

#[test]
fn server_cookie_has_the_interoperable_layout() {
    let keeper = CookieKeeper::from_secret(&[5; 16]);
    let cookie = keeper.server_cookie_at(&CLIENT, address("192.0.2.7"), 0x1234_5678);
    assert_eq!(cookie.len(), SERVER_COOKIE_LEN);
    assert_eq!(cookie[0], 1, "Version");
    assert_eq!(&cookie[1..4], &[0, 0, 0], "Reserved는 0입니다");
    assert_eq!(
        &cookie[4..8],
        &0x1234_5678u32.to_be_bytes(),
        "Timestamp는 네트워크 바이트 순서입니다"
    );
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
        address("198.51.100.100"),
        1_559_731_985,
    );
    assert_eq!(cookie, expected);
}

#[test]
fn every_node_and_version_makes_the_same_cookie_of_a_master_secret() {
    let keeper = CookieKeeper::from_master_secret(&[0x11; 16]);
    let expected = [
        0x01, 0x00, 0x00, 0x00, 0x6b, 0x49, 0xd2, 0x00, 0x2d, 0x52, 0xcc, 0xbc, 0xb5, 0x91, 0xe3,
        0xd1,
    ];
    let ip = address("2001:db8::53");
    assert_eq!(
        keeper.server_cookie_at(&CLIENT, ip, 1_800_000_000),
        expected
    );
}

#[test]
fn rotating_secret_accepts_the_previous_epoch_at_the_boundary() {
    let keeper = CookieKeeper::from_master_secret(&[0x5a; 16]);
    let ip = address("192.0.2.53");
    let boundary = SECRET_EPOCH_SECS * 700;
    let end = boundary + SECRET_EPOCH_SECS - 1;
    assert_ne!(keeper.keys_at(boundary - 1), keeper.keys_at(boundary));
    assert_eq!(keeper.keys_at(boundary), keeper.keys_at(end));
    for stamp in [boundary - 1, boundary] {
        let given = option(&keeper.server_cookie_at(&CLIENT, ip, stamp));
        let cookie = Cookie::parse(&given).unwrap();
        assert!(keeper.issued_by(&cookie, ip, boundary + 1), "{stamp}");
    }
}

#[test]
fn the_keys_of_two_neighboring_epochs_are_kept() {
    let keeper = CookieKeeper::from_master_secret(&[0x5a; 16]);
    let kept = |epoch| keeper.rotating.as_ref().unwrap()[epoch as usize % 2].get(epoch);
    for epoch in [0, 1, 0, 1, 2, 1, 700, 699, 700, 3] {
        let keys = keeper.keys_at(epoch * SECRET_EPOCH_SECS);
        assert_eq!(keys, keeper.derive(epoch), "{epoch}");
        assert_eq!(kept(epoch), Some(keys), "{epoch}");
    }
    assert!(kept(700).is_some());
}

#[test]
fn keys_read_halfway_through_a_write_belong_to_no_epoch() {
    let keeper = CookieKeeper::from_master_secret(&[0x5a; 16]);
    let words = |epoch| {
        let slot = EpochKeys::unset();
        slot.set(epoch, keeper.derive(epoch));
        slot.0.map(AtomicU64::into_inner)
    };
    let states = [words(4), words(6)];
    for written in 0..8 {
        let word = |at: usize| AtomicU64::new(states[written >> at & 1][at]);
        let slot = EpochKeys(std::array::from_fn(word));
        assert_eq!(slot.get(4).is_some(), written == 0, "{written:03b}");
        assert_eq!(slot.get(6).is_some(), written == 7, "{written:03b}");
    }
}

#[test]
fn a_cookie_is_taken_for_an_hour_and_from_a_clock_five_minutes_ahead() {
    let keeper = CookieKeeper::from_secret(&[6; 16]);
    let ip = address("192.0.2.9");
    let taken = |stamp: u32, now| {
        let given = option(&keeper.server_cookie_at(&CLIENT, ip, stamp));
        keeper.issued_by(&Cookie::parse(&given).unwrap(), ip, now)
    };
    for now in [1_800_000_000, 100, u32::MAX - 100] {
        for (age, expected) in [
            (0, true),
            (3600, true),
            (3601, false),
            (7200, false),
            (-300, true),
            (-301, false),
        ] {
            let stamp = now.wrapping_add_signed(-age);
            assert_eq!(taken(stamp, now), expected, "{now} {age}");
        }
    }
}
