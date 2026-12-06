use super::*;
use crate::dhcp6::message::{
    ia_addr_option, standard_dhcp6_datagram_len, DHCP6_RECV_CAPACITY, OPT_IA_ADDR, OPT_STATUS_CODE,
};
use crate::dhcp6::pool::lease_expiry;
use crate::dhcp6::testing::{cfg, solicit, unknown_option_flood_wire};

fn ia_status(ia_na: &[u8]) -> Option<u16> {
    let parsed = parse_ia_na(ia_na)?;
    let mut options = parsed.options;
    while !options.is_empty() {
        let code = u16::from_be_bytes([options[0], options[1]]);
        let len = u16::from_be_bytes([options[2], options[3]]) as usize;
        let end = 4 + len;
        if code == OPT_STATUS_CODE && len >= 2 {
            return Some(u16::from_be_bytes([options[4], options[5]]));
        }
        options = &options[end..];
    }
    None
}

/// In request order.
fn assigned_ias(message: &Dhcp6Message) -> Vec<([u8; 4], Ipv6Addr)> {
    message
        .options
        .iter()
        .filter(|(code, _)| *code == OPT_IA_NA)
        .filter_map(|(_, data)| {
            let ia = parse_ia_na(data)?;
            Some((ia.iaid, Ipv6Addr::from(ia.first_address()?)))
        })
        .collect()
}

fn ia_lifetimes(message: &Dhcp6Message) -> (u32, u32, u32, u32) {
    let ia = message.option(OPT_IA_NA).expect("IA_NA 응답");
    assert!(ia.len() >= 40);
    (
        u32::from_be_bytes(ia[4..8].try_into().unwrap()),
        u32::from_be_bytes(ia[8..12].try_into().unwrap()),
        u32::from_be_bytes(ia[32..36].try_into().unwrap()),
        u32::from_be_bytes(ia[36..40].try_into().unwrap()),
    )
}

#[test]
/// Neither saturates in the T2 computation nor loses the infinity meaning.
fn large_lease_lifetime_keeps_rfc_renewal_timers() {
    for lease in [u32::MAX - 1, u32::MAX] {
        let mut c = cfg();
        c.lease_secs = lease;
        let reply = handle(
            &solicit(b"large-lifetime", lease.to_be_bytes()),
            &mut Lease6Pool::new(&c),
            &c,
        )
        .unwrap();
        let (t1, t2, preferred, valid) = ia_lifetimes(&reply);
        let expected = if lease == u32::MAX {
            (u32::MAX, u32::MAX)
        } else {
            (lease / 2, (u64::from(lease) * 4 / 5) as u32)
        };

        assert_eq!((t1, t2), expected);
        assert_eq!((preferred, valid), (lease, lease));
        assert!(t1 <= t2 && t2 <= valid);
    }
    assert_eq!(lease_expiry(123, u32::MAX), u64::MAX);
    assert_eq!(
        lease_expiry(123, u32::MAX - 1),
        123 + u64::from(u32::MAX - 1)
    );
}

#[test]
/// Truncation at the receive buffer must not hide a trailing duplicate CLIENT_ID.
fn receive_capacity_covers_tail_option_validation() {
    let c = cfg();
    let mut request = solicit(b"tail-dup", [0, 0, 0, 1]);
    let prefix_len = request.encode().len();
    let filler_len = 1500usize
        .checked_sub(prefix_len + 4)
        .expect("테스트 prefix가 1500바이트보다 작아야 합니다");
    request.options.push((65_000, vec![0; filler_len]));
    let prefix = request.encode();
    assert_eq!(prefix.len(), 1500);

    let mut full = prefix.clone();
    full.extend_from_slice(&OPT_CLIENT_ID.to_be_bytes());
    full.extend_from_slice(&8u16.to_be_bytes());
    full.extend_from_slice(b"tail-dup");
    assert!(full.len() < MAX_STANDARD_IPV6_UDP_PAYLOAD);

    let truncated = Dhcp6Message::parse(&prefix).unwrap();
    assert!(handle(&truncated, &mut Lease6Pool::new(&c), &c).is_some());
    assert!(Dhcp6Message::parse(&full).is_none());
    let receive_buffer = vec![0u8; DHCP6_RECV_CAPACITY];
    assert!(
        receive_buffer.get(MAX_STANDARD_IPV6_UDP_PAYLOAD).is_some(),
        "작은 recv_from 버퍼는 뒤쪽 중복 식별자를 버리고 앞부분만 실행합니다"
    );
    assert_eq!(
        standard_dhcp6_datagram_len(MAX_STANDARD_IPV6_UDP_PAYLOAD),
        Some(MAX_STANDARD_IPV6_UDP_PAYLOAD)
    );
    assert_eq!(
        standard_dhcp6_datagram_len(MAX_STANDARD_IPV6_UDP_PAYLOAD + 1),
        None
    );
}

#[test]
/// Ignored options are not amplified into owned Vecs and option metadata.
fn unknown_option_flood_is_ignored_without_storage_amplification() {
    let c = cfg();
    let wire = unknown_option_flood_wire(16_000);
    let parsed = Dhcp6Message::parse(&wire).unwrap();

    assert_eq!(parsed.options.len(), 2);
    assert!(parsed.options.capacity() <= 4);
    assert!(handle(&parsed, &mut Lease6Pool::new(&c), &c).is_some());
}

#[test]
/// The worst-case multi-IA response is checked against the UDP limit before any state changes.
fn multi_ia_response_budget_is_checked_before_state_changes() {
    let mut c = cfg();
    c.range_end = "2001:db8::ffff".parse().unwrap();
    let duid = b"response-budget";
    let capacity = response_ia_capacity(duid.len(), &c, SOLICIT, &[]).unwrap();
    let request_with = |count: usize| {
        let mut request = solicit(duid, 0u32.to_be_bytes());
        for iaid in 1..count as u32 {
            let mut ia = Vec::from(iaid.to_be_bytes());
            ia.extend_from_slice(&[0; 8]);
            request.options.push((OPT_IA_NA, ia));
        }
        request
    };

    let mut fitting_pool = Lease6Pool::new(&c);
    let fitting = handle(&request_with(capacity), &mut fitting_pool, &c).unwrap();
    assert!(fitting.encode().len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
    assert_eq!(fitting_pool.held(), capacity);

    let mut oversized_pool = Lease6Pool::new(&c);
    assert!(handle(&request_with(capacity + 1), &mut oversized_pool, &c).is_none());
    assert_eq!(oversized_pool.held(), 0);

    // Requested DNR options count against the same budget.
    c.dnr = vec![vec![0; 4_000]];
    let with_dnr = response_ia_capacity(duid.len(), &c, SOLICIT, &c.dnr).unwrap();
    assert!(with_dnr < capacity);
    let asking = |count: usize| {
        let mut request = request_with(count);
        request.options.push((OPT_ORO, vec![0, 144]));
        request
    };
    let mut pool = Lease6Pool::new(&c);
    let fitting = handle(&asking(with_dnr), &mut pool, &c).unwrap();
    assert!(fitting.encode().len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
    let mut pool = Lease6Pool::new(&c);
    assert!(handle(&asking(with_dnr + 1), &mut pool, &c).is_none());
    assert_eq!(pool.held(), 0);
}

#[test]
fn dnr_options_go_out_only_when_the_oro_asks() {
    let mut c = cfg();
    c.dnr = vec![vec![0, 1, 0xaa], vec![0, 3, 0xbb]];
    let dnr_values = |reply: &Dhcp6Message| -> Vec<Vec<u8>> {
        reply
            .options
            .iter()
            .filter(|(code, _)| *code == 144)
            .map(|(_, value)| value.clone())
            .collect()
    };
    let duid = b"dnr-client";

    let mut pool = Lease6Pool::new(&c);
    let plain = handle(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
    assert!(dnr_values(&plain).is_empty());

    let mut asking = solicit(duid, [0, 0, 0, 2]);
    asking.options.push((OPT_ORO, vec![0, 23, 0, 144]));
    let advertise = handle(&asking, &mut pool, &c).unwrap();
    assert_eq!(dnr_values(&advertise), c.dnr);
    let wire = advertise.encode();
    let first = wire
        .windows(4)
        .position(|w| w == [0, 144, 0, 3])
        .expect("OPTION_V6_DNR");
    assert_eq!(
        &wire[first..first + 14],
        b"\x00\x90\x00\x03\x00\x01\xaa\x00\x90\x00\x03\x00\x03\xbb"
    );

    let information = Dhcp6Message {
        msg_type: INFORMATION_REQUEST,
        txid: [4, 5, 6],
        options: vec![(OPT_ORO, vec![0, 144])],
    };
    let reply = handle(&information, &mut pool, &c).unwrap();
    assert_eq!(dnr_values(&reply), c.dnr);

    c.dnr.clear();
    assert!(dnr_values(&handle(&asking, &mut pool, &c).unwrap()).is_empty());
}

#[test]
#[ignore = "마이크로벤치: cargo test -p onetdns --release bench_dhcp6_many_ia_validation -- --ignored --nocapture"]
/// Whether validation cost grows with the square of the IA count.
fn bench_dhcp6_many_ia_validation() {
    const IA_COUNT: usize = 1_024;
    const OPS: usize = 64;
    let mut request = solicit(b"many-ia", 0u32.to_be_bytes());
    for iaid in 1..IA_COUNT as u32 {
        let mut ia = Vec::from(iaid.to_be_bytes());
        ia.extend_from_slice(&[0; 8]);
        request.options.push((OPT_IA_NA, ia));
    }

    let started = std::time::Instant::now();
    for _ in 0..OPS {
        assert_eq!(
            std::hint::black_box(validate_ia_nas(std::hint::black_box(&request), usize::MAX,)),
            Some(IA_COUNT)
        );
    }
    println!(
        "dhcp6_many_ia count={IA_COUNT} ns_per_validation={}",
        started.elapsed().as_nanos() / OPS as u128
    );
}

#[test]
fn solicit_advertises_request_replies() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);

    let adv = handle(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
    assert_eq!(adv.msg_type, ADVERTISE);
    assert_eq!(adv.option(OPT_CLIENT_ID), Some(b"duid-a".as_slice()));
    assert_eq!(adv.option(OPT_SERVER_ID), Some(c.server_duid.as_slice()));

    let ia = adv.option(OPT_IA_NA).unwrap();
    let addr_bytes = &ia[16..32];
    let address = Ipv6Addr::from(<[u8; 16]>::try_from(addr_bytes).unwrap());
    assert_eq!(address, "2001:db8::100".parse::<Ipv6Addr>().unwrap());

    let mut req = solicit(b"duid-a", [1, 0, 0, 1]);
    req.msg_type = REQUEST;
    req.options.retain(|(code, _)| *code != OPT_IA_NA);
    req.options
        .push(ia_na_option([1, 0, 0, 1], 0, 0, address, 3_600));
    req.options.push((OPT_SERVER_ID, c.server_duid.clone()));
    let reply = handle(&req, &mut pool, &c).unwrap();
    assert_eq!(reply.msg_type, REPLY);
    assert_eq!(pool.active(), 1);

    let mut changed = c.clone();
    changed.dns = vec!["2001:db8::53".parse().unwrap()];
    pool.reconfigure(&changed);
    assert_eq!(pool.active(), 1);
    let other = handle(&solicit(b"duid-b", [2, 0, 0, 2]), &mut pool, &changed).unwrap();
    let other_ia = other.option(OPT_IA_NA).unwrap();
    assert_ne!(
        Ipv6Addr::from(<[u8; 16]>::try_from(&other_ia[16..32]).unwrap()),
        address
    );
}

#[test]
fn only_a_reply_that_binds_leaves_a_lease_file_write() {
    let path = std::env::temp_dir().join(format!("onetdns-lease6-take-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let mut pool = Lease6Pool::new(&c);

    let adv = handle(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
    assert!(
        pool.take_save().is_none(),
        "광고만으로는 임대 파일을 쓰지 않습니다"
    );
    let ia = adv.option(OPT_IA_NA).unwrap();
    let address = Ipv6Addr::from(<[u8; 16]>::try_from(&ia[16..32]).unwrap());
    let mut req = solicit(b"duid-a", [1, 0, 0, 1]);
    req.msg_type = REQUEST;
    req.options.retain(|(code, _)| *code != OPT_IA_NA);
    req.options
        .push(ia_na_option([1, 0, 0, 1], 0, 0, address, 3_600));
    req.options.push((OPT_SERVER_ID, c.server_duid.clone()));
    assert_eq!(handle(&req, &mut pool, &c).unwrap().msg_type, REPLY);
    pool.take_save()
        .expect("주소를 묶은 응답 앞에는 임대 파일 쓰기가 있어야 합니다")
        .write()
        .unwrap();
    assert!(pool.take_save().is_none());
    assert_eq!(Lease6Pool::new(&c).active(), 1);
    let _ = std::fs::remove_file(&path);
}

#[test]
/// Devices that saw the O flag in a router advertisement ask for DNS servers only this way.
/// Requests carrying IA options or naming another server are dropped per RFC 8415.
fn information_request_gets_dns_servers() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let mut info = Dhcp6Message {
        msg_type: INFORMATION_REQUEST,
        txid: [7, 7, 7],
        options: vec![(OPT_CLIENT_ID, b"stateless".to_vec())],
    };
    let reply = handle(&info, &mut pool, &c).unwrap();
    assert_eq!(reply.msg_type, REPLY);
    assert_eq!(reply.txid, [7, 7, 7]);
    assert_eq!(reply.option(OPT_SERVER_ID), Some(c.server_duid.as_slice()));
    assert_eq!(reply.option(OPT_CLIENT_ID), Some(b"stateless".as_slice()));
    assert_eq!(
        reply.option(OPT_DNS_SERVERS),
        Some(
            "2001:db8::1"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
                .as_slice()
        )
    );
    assert_eq!(pool.active(), 0);

    let anonymous = Dhcp6Message {
        msg_type: INFORMATION_REQUEST,
        txid: [8, 8, 8],
        options: Vec::new(),
    };
    assert!(handle(&anonymous, &mut pool, &c).is_some());

    info.options.push((OPT_SERVER_ID, b"someone-else".to_vec()));
    assert!(handle(&info, &mut pool, &c).is_none());
    info.options.pop();
    assert!(handle(&info, &mut pool, &c).is_some());
    for code in [OPT_IA_NA, OPT_IA_TA, OPT_IA_PD] {
        info.options.push((code, vec![0; 12]));
        let received = Dhcp6Message::parse(&info.encode()).unwrap();
        assert!(handle(&received, &mut pool, &c).is_none(), "{code}");
        info.options.pop();
    }
}

#[test]
fn request_commits_the_address_advertised_to_each_duid() {
    let mut c = cfg();
    c.range_end = c.range_start;
    let mut pool = Lease6Pool::new(&c);

    let advertised = handle(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
    let address = Ipv6Addr::from(
        <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
    );

    let exhausted = handle(&solicit(b"duid-b", [2, 0, 0, 2]), &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(exhausted.option(OPT_IA_NA).unwrap()),
        Some(STATUS_NO_ADDRS_AVAIL),
        "점유된 주소를 중복 광고하지 말고 명시적으로 고갈을 알려야 합니다"
    );

    let mut request = solicit(b"duid-a", [1, 0, 0, 1]);
    request.msg_type = REQUEST;
    request.options.retain(|(code, _)| *code != OPT_IA_NA);
    request
        .options
        .push(ia_na_option([1, 0, 0, 1], 0, 0, address, 3_600));
    request.options.push((OPT_SERVER_ID, c.server_duid.clone()));
    let reply = handle(&request, &mut pool, &c).unwrap();
    let committed =
        Ipv6Addr::from(<[u8; 16]>::try_from(&reply.option(OPT_IA_NA).unwrap()[16..32]).unwrap());

    assert_eq!(committed, address);
    assert_eq!(pool.snapshot()[0].ip, address);
}

#[test]
/// A mismatched IAADDR changes no state.
fn request_and_release_require_the_owned_ia_address() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"duid-owned";
    let advertised = handle(&solicit(duid, [7, 0, 0, 1]), &mut pool, &c).unwrap();
    let address = Ipv6Addr::from(
        <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
    );
    let wrong = Ipv6Addr::from(u128::from(address) + 1);

    let mut bad_request = solicit(duid, [7, 0, 0, 1]);
    bad_request.msg_type = REQUEST;
    bad_request.options.retain(|(code, _)| *code != OPT_IA_NA);
    bad_request
        .options
        .push(ia_na_option([7, 0, 0, 1], 0, 0, wrong, 3_600));
    bad_request
        .options
        .push((OPT_SERVER_ID, c.server_duid.clone()));
    let bad_request_reply = handle(&bad_request, &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(bad_request_reply.option(OPT_IA_NA).unwrap()),
        Some(STATUS_NO_ADDRS_AVAIL)
    );
    assert_eq!(pool.active(), 0);

    let mut good_request = bad_request;
    good_request.options.retain(|(code, _)| *code != OPT_IA_NA);
    good_request
        .options
        .push(ia_na_option([7, 0, 0, 1], 0, 0, address, 3_600));
    assert!(handle(&good_request, &mut pool, &c).is_some());
    assert_eq!(pool.active(), 1);

    let mut bad_renew = good_request.clone();
    bad_renew.msg_type = RENEW;
    bad_renew.options.retain(|(code, _)| *code != OPT_IA_NA);
    bad_renew
        .options
        .push(ia_na_option([7, 0, 0, 1], 0, 0, wrong, 3_600));
    let bad_renew_reply = handle(&bad_renew, &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(bad_renew_reply.option(OPT_IA_NA).unwrap()),
        Some(STATUS_NO_BINDING)
    );
    assert_eq!(pool.active(), 1);

    let mut good_renew = bad_renew;
    good_renew.options.retain(|(code, _)| *code != OPT_IA_NA);
    good_renew
        .options
        .push(ia_na_option([7, 0, 0, 1], 0, 0, address, 3_600));
    assert!(handle(&good_renew, &mut pool, &c).is_some());
    assert_eq!(pool.active(), 1);

    let mut bad_release = good_renew;
    bad_release.msg_type = RELEASE;
    bad_release.options.retain(|(code, _)| *code != OPT_IA_NA);
    bad_release
        .options
        .push(ia_na_option([7, 0, 0, 1], 0, 0, wrong, 0));
    let bad_release_reply = handle(&bad_release, &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(bad_release_reply.option(OPT_IA_NA).unwrap()),
        Some(STATUS_NO_BINDING)
    );
    assert_eq!(pool.active(), 1);

    bad_release.options.retain(|(code, _)| *code != OPT_IA_NA);
    bad_release
        .options
        .push(ia_na_option([7, 0, 0, 1], 0, 0, address, 0));
    let released = handle(&bad_release, &mut pool, &c).unwrap();
    assert_eq!(released.msg_type, REPLY);
    assert_eq!(
        released.option(OPT_STATUS_CODE),
        Some(STATUS_SUCCESS.to_be_bytes().as_slice())
    );
    assert_eq!(pool.active(), 0);
}

#[test]
fn an_address_that_is_only_offered_cannot_be_renewed_or_released() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let advertised = handle(&solicit(b"duid-offered", [7, 0, 0, 1]), &mut pool, &c).unwrap();
    let [(iaid, address)] = assigned_ias(&advertised)[..] else {
        panic!("IA 하나를 광고해야 합니다");
    };
    let mut request = solicit(b"duid-offered", iaid);
    request.options = vec![
        (OPT_CLIENT_ID, b"duid-offered".to_vec()),
        ia_na_option(iaid, 0, 0, address, 0),
        (OPT_SERVER_ID, c.server_duid.clone()),
    ];
    for kind in [RENEW, RELEASE] {
        request.msg_type = kind;
        let reply = handle(&request, &mut pool, &c).unwrap();
        assert_eq!(
            ia_status(reply.option(OPT_IA_NA).unwrap()),
            Some(STATUS_NO_BINDING)
        );
        assert_eq!(pool.active(), 0);
    }
    request.msg_type = REQUEST;
    let reply = handle(&request, &mut pool, &c).unwrap();
    assert_eq!(assigned_ias(&reply), [(iaid, address)]);
    assert_eq!(pool.active(), 1);
}

#[test]
/// Missing, truncated, or repeated IA_NA is refused.
fn address_messages_require_one_well_formed_ia_na() {
    let c = cfg();
    let mut truncated_nested = vec![0; 12];
    truncated_nested.extend_from_slice(&OPT_IA_ADDR.to_be_bytes());
    truncated_nested.extend_from_slice(&24u16.to_be_bytes());
    truncated_nested.extend_from_slice(&[0; 8]);
    let (_, mut multiple_address_hints) =
        ia_na_option([0, 0, 0, 1], 0, 0, "2001:db8::100".parse().unwrap(), 3_600);
    multiple_address_hints.extend_from_slice(&ia_addr_option(
        "2001:db8::101".parse().unwrap(),
        3_600,
        3_600,
    ));
    let (_, mut truncated_address_suboption) =
        ia_na_option([0, 0, 0, 1], 0, 0, "2001:db8::100".parse().unwrap(), 3_600);
    truncated_address_suboption[14..16].copy_from_slice(&26u16.to_be_bytes());
    truncated_address_suboption.extend_from_slice(&[0, 1]);
    for options in [
        vec![(OPT_CLIENT_ID, b"missing".to_vec())],
        vec![
            (OPT_CLIENT_ID, b"short".to_vec()),
            (OPT_IA_NA, vec![0, 0, 0, 1]),
        ],
        vec![
            (OPT_CLIENT_ID, b"duplicate".to_vec()),
            (OPT_IA_NA, vec![0; 12]),
            (OPT_IA_NA, vec![0; 12]),
        ],
        vec![
            (OPT_CLIENT_ID, b"truncated-nested".to_vec()),
            (OPT_IA_NA, truncated_nested),
        ],
        vec![
            (OPT_CLIENT_ID, b"truncated-address-child".to_vec()),
            (OPT_IA_NA, truncated_address_suboption),
        ],
        vec![
            (OPT_CLIENT_ID, b"duplicate-client".to_vec()),
            (OPT_CLIENT_ID, b"duplicate-client".to_vec()),
            (OPT_IA_NA, vec![0; 12]),
        ],
    ] {
        let request = Dhcp6Message {
            msg_type: SOLICIT,
            txid: [1, 2, 3],
            options,
        };
        assert!(handle(&request, &mut Lease6Pool::new(&c), &c).is_none());
    }

    let multiple_hints = Dhcp6Message {
        msg_type: SOLICIT,
        txid: [1, 2, 3],
        options: vec![
            (OPT_CLIENT_ID, b"multiple-address-hints".to_vec()),
            (OPT_IA_NA, multiple_address_hints),
        ],
    };
    assert!(handle(&multiple_hints, &mut Lease6Pool::new(&c), &c).is_some());
}

#[test]
/// A repeated SERVER_ID cannot commit a valid offer.
fn request_requires_one_server_id() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"duplicate-server";
    let advertised = handle(&solicit(duid, [4, 0, 0, 1]), &mut pool, &c).unwrap();
    let address = Ipv6Addr::from(
        <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
    );
    let mut request = Dhcp6Message {
        msg_type: REQUEST,
        txid: [1, 2, 3],
        options: vec![
            (OPT_CLIENT_ID, duid.to_vec()),
            ia_na_option([4, 0, 0, 1], 0, 0, address, 3_600),
            (OPT_SERVER_ID, c.server_duid.clone()),
            (OPT_SERVER_ID, c.server_duid.clone()),
        ],
    };

    assert!(handle(&request, &mut pool, &c).is_none());
    assert_eq!(pool.active(), 0);
    request.options.pop();
    assert!(handle(&request, &mut pool, &c).is_some());
    assert_eq!(pool.active(), 1);
}

#[test]
fn same_duid_can_hold_distinct_iaids() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"multi-interface-client";

    let first = handle(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
    let second = handle(&solicit(duid, [0, 0, 0, 2]), &mut pool, &c).unwrap();
    let first_address = &first.option(OPT_IA_NA).unwrap()[16..32];
    let second_address = &second.option(OPT_IA_NA).unwrap()[16..32];

    assert_ne!(
        first_address, second_address,
        "DUID만 키로 쓰면 서로 다른 인터페이스의 IA가 같은 offer로 합쳐집니다"
    );
}

#[test]
/// Knowing the advertised address is not enough to commit the offer under another IAID.
fn request_cannot_switch_the_offered_iaid() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"iaid-switch";
    let advertised = handle(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
    let address = Ipv6Addr::from(
        <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
    );
    let request = Dhcp6Message {
        msg_type: REQUEST,
        txid: [1, 2, 3],
        options: vec![
            (OPT_CLIENT_ID, duid.to_vec()),
            ia_na_option([0, 0, 0, 2], 0, 0, address, 0),
            (OPT_SERVER_ID, c.server_duid.clone()),
        ],
    };

    let reply = handle(&request, &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(reply.option(OPT_IA_NA).unwrap()),
        Some(STATUS_NO_ADDRS_AVAIL)
    );
    assert_eq!(pool.active(), 0);
}

#[test]
/// busybox udhcpc6 sends its Request with the IAID alone.
fn a_request_without_an_address_hint_commits_the_offer() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"no-hint";
    let advertised = handle(&solicit(duid, [0, 0, 0, 3]), &mut pool, &c).unwrap();
    let address = Ipv6Addr::from(
        <[u8; 16]>::try_from(&advertised.option(OPT_IA_NA).unwrap()[16..32]).unwrap(),
    );
    let request = Dhcp6Message {
        msg_type: REQUEST,
        txid: [1, 2, 3],
        options: vec![
            (OPT_CLIENT_ID, duid.to_vec()),
            (OPT_IA_NA, vec![0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0]),
            (OPT_SERVER_ID, c.server_duid.clone()),
        ],
    };

    let reply = handle(&request, &mut pool, &c).unwrap();
    let committed =
        Ipv6Addr::from(<[u8; 16]>::try_from(&reply.option(OPT_IA_NA).unwrap()[16..32]).unwrap());
    assert_eq!(committed, address);
    assert_eq!(pool.active(), 1);
}

#[test]
fn solicit_handles_multiple_identity_associations() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let mut request = solicit(b"multi-ia", [0, 0, 0, 1]);
    request.options.push((OPT_IA_NA, {
        let mut ia = Vec::from([0, 0, 0, 2]);
        ia.extend_from_slice(&[0; 8]);
        ia
    }));

    let advertised = handle(&request, &mut pool, &c).unwrap();
    let ias: Vec<&[u8]> = advertised
        .options
        .iter()
        .filter(|(code, _)| *code == OPT_IA_NA)
        .map(|(_, data)| data.as_slice())
        .collect();
    assert_eq!(ias.len(), 2);
    assert_eq!(&ias[0][..4], &[0, 0, 0, 1]);
    assert_eq!(&ias[1][..4], &[0, 0, 0, 2]);
    assert_ne!(&ias[0][16..32], &ias[1][16..32]);
}

#[test]
/// Releasing one IA leaves the others.
fn multiple_identity_associations_have_independent_lifecycles() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"multi-ia-lifecycle";
    let mut solicit_message = solicit(duid, [0, 0, 0, 1]);
    solicit_message.options.push((OPT_IA_NA, {
        let mut ia = Vec::from([0, 0, 0, 2]);
        ia.extend_from_slice(&[0; 8]);
        ia
    }));
    let advertised = handle(&solicit_message, &mut pool, &c).unwrap();
    let assigned = assigned_ias(&advertised);
    assert_eq!(assigned.len(), 2);

    let address_options = || {
        assigned
            .iter()
            .map(|(iaid, address)| ia_na_option(*iaid, 0, 0, *address, 0))
            .collect::<Vec<_>>()
    };
    let mut request_options = vec![(OPT_CLIENT_ID, duid.to_vec())];
    request_options.extend(address_options());
    request_options.push((OPT_SERVER_ID, c.server_duid.clone()));
    let request = Dhcp6Message {
        msg_type: REQUEST,
        txid: [4, 5, 6],
        options: request_options,
    };
    let reply = handle(&request, &mut pool, &c).unwrap();
    assert_eq!(assigned_ias(&reply), assigned);
    assert_eq!(pool.active(), 2);

    let mut renew = request.clone();
    renew.msg_type = RENEW;
    assert_eq!(
        assigned_ias(&handle(&renew, &mut pool, &c).unwrap()),
        assigned
    );
    assert_eq!(pool.active(), 2);

    let release = Dhcp6Message {
        msg_type: RELEASE,
        txid: [7, 8, 9],
        options: vec![
            (OPT_CLIENT_ID, duid.to_vec()),
            ia_na_option(assigned[0].0, 0, 0, assigned[0].1, 0),
            (OPT_SERVER_ID, c.server_duid.clone()),
        ],
    };
    let released = handle(&release, &mut pool, &c).unwrap();
    assert_eq!(
        released.option(OPT_STATUS_CODE),
        Some(STATUS_SUCCESS.to_be_bytes().as_slice())
    );
    assert_eq!(pool.active(), 1);
    assert_eq!(pool.snapshot()[0].iaid, assigned[1].0);
    assert_eq!(pool.snapshot()[0].ip, assigned[1].1);
}

#[test]
/// Per RFC 9915.
fn solicit_with_server_id_is_discarded() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let mut request = solicit(b"server-id-in-solicit", [0, 0, 0, 1]);
    request.options.push((OPT_SERVER_ID, c.server_duid.clone()));

    assert!(handle(&request, &mut pool, &c).is_none());
    assert_eq!(pool.held(), 0);
}
