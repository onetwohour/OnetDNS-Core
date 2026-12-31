use onetdns_core::test_scratch::ScratchDir;
use std::net::Ipv6Addr;

use super::*;
use crate::dhcp6::message::{
    IaNa, Options, CONFIRM, DECLINE, DHCP6_RECV_CAPACITY, INFORMATION_REQUEST,
    MAX_STANDARD_IPV6_UDP_PAYLOAD, OPT_DNS_SERVERS, OPT_IA_ADDR, OPT_IA_NA, OPT_IA_PD, OPT_IA_TA,
    OPT_ORO, REBIND, RELEASE, RENEW, REQUEST, SOLICIT,
};
use crate::dhcp6::pool::lease_expiry;
use crate::dhcp6::testing::{
    answer, cfg, empty_ia_na, ia_addr_option, ia_na_option, solicit, Message,
};
use onetdns_core::unix_now;

fn to_every_server(msg_type: u8, duid: &[u8], iaid: [u8; 4], address: Ipv6Addr) -> Message {
    Message {
        msg_type,
        txid: [1, 2, 3],
        options: vec![(OPT_CLIENT_ID, duid.to_vec()), ia_na_option(iaid, address)],
    }
}

fn about_address(
    msg_type: u8,
    duid: &[u8],
    iaid: [u8; 4],
    address: Ipv6Addr,
    cfg: &Dhcp6Config,
) -> Message {
    let mut message = to_every_server(msg_type, duid, iaid, address);
    message
        .options
        .push((OPT_SERVER_ID, cfg.server_duid.clone()));
    message
}

fn lease(duid: &[u8], iaid: [u8; 4], pool: &mut Lease6Pool, cfg: &Dhcp6Config) -> Ipv6Addr {
    let address = assigned_address(&answer(&solicit(duid, iaid), pool, cfg).unwrap());
    let request = about_address(REQUEST, duid, iaid, address, cfg);
    assert_eq!(
        assigned_address(&answer(&request, pool, cfg).unwrap()),
        address
    );
    address
}

fn status(message: &Message) -> Option<u16> {
    Some(u16::from_be_bytes(
        message.option(OPT_STATUS_CODE)?.try_into().unwrap(),
    ))
}

fn ia_status(message: &Message) -> Option<u16> {
    let ia = message.option(OPT_IA_NA).expect("IA_NA 하나");
    let (_, status) = Options(&ia[12..])
        .flatten()
        .find(|(code, _)| *code == OPT_STATUS_CODE)?;
    Some(u16::from_be_bytes(status.try_into().unwrap()))
}

fn assigned_ias(message: &Message) -> Vec<([u8; 4], Ipv6Addr)> {
    message
        .options
        .iter()
        .filter(|(code, _)| *code == OPT_IA_NA)
        .filter_map(|(_, data)| {
            let ia = IaNa::parse(data)?;
            Some((ia.iaid, Ipv6Addr::from(ia.addresses().next()?)))
        })
        .collect()
}

fn assigned_address(message: &Message) -> Ipv6Addr {
    let [(_, address)] = assigned_ias(message)[..] else {
        panic!("IA 하나에 주소가 있어야 합니다");
    };
    address
}

fn ia_lifetimes(message: &Message) -> (u32, u32, u32, u32) {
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
fn large_lease_lifetime_keeps_rfc_renewal_timers() {
    for lease in [u32::MAX - 1, u32::MAX] {
        let mut c = cfg();
        c.lease_secs = lease;
        let reply = answer(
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
    let now = std::time::Duration::from_secs(123);
    assert_eq!(lease_expiry(now, u32::MAX), u64::MAX);
    assert_eq!(
        lease_expiry(now, u32::MAX - 1),
        123 + u64::from(u32::MAX - 1)
    );
}

#[test]
fn receive_capacity_covers_tail_option_validation() {
    let c = cfg();
    let mut request = solicit(b"tail-dup", [0, 0, 0, 1]);
    let filler = 1500 - request.encode().len() - 4;
    request.options.push((65_000, vec![0; filler]));
    assert!(answer(&request, &mut Lease6Pool::new(&c), &c).is_some());

    request.options.push((OPT_CLIENT_ID, b"tail-dup".to_vec()));
    assert!(answer(&request, &mut Lease6Pool::new(&c), &c).is_none());
    assert!(
        request.encode().len() < DHCP6_RECV_CAPACITY,
        "작은 recv_from 버퍼는 뒤쪽 중복 식별자를 버리고 앞부분만 실행합니다"
    );
}

#[test]
fn unknown_options_are_ignored() {
    let c = cfg();
    let mut request = solicit(b"unknown-flood", [0, 0, 0, 1]);
    request
        .options
        .extend((0..16_000).map(|_| (65_000, Vec::new())));
    assert!(answer(&request, &mut Lease6Pool::new(&c), &c).is_some());
}

#[test]
fn multi_ia_response_budget_is_checked_before_state_changes() {
    let mut c = cfg();
    c.range_end = "2001:db8::ffff".parse().unwrap();
    c.dnr = vec![vec![0; 4_000]];
    let request_with = |count: usize, asks_for_dnr: bool| {
        let mut request = solicit(b"response-budget", [0; 4]);
        request
            .options
            .extend((1..count as u32).map(|iaid| empty_ia_na(iaid.to_be_bytes())));
        if asks_for_dnr {
            request.options.push((OPT_ORO, vec![0, 144]));
        }
        request
    };
    let capacity = |asks_for_dnr| {
        let one = answer(&request_with(1, asks_for_dnr), &mut Lease6Pool::new(&c), &c);
        let per_ia = 4 + ia_na_option([0; 4], Ipv6Addr::UNSPECIFIED).1.len();
        1 + (MAX_STANDARD_IPV6_UDP_PAYLOAD - one.unwrap().encode().len()) / per_ia
    };
    assert!(capacity(true) < capacity(false));

    for asks_for_dnr in [false, true] {
        let fits = capacity(asks_for_dnr);
        let mut pool = Lease6Pool::new(&c);
        let reply = answer(&request_with(fits, asks_for_dnr), &mut pool, &c).unwrap();
        assert!(reply.encode().len() <= MAX_STANDARD_IPV6_UDP_PAYLOAD);
        assert_eq!(pool.held(), fits);

        let mut pool = Lease6Pool::new(&c);
        assert!(answer(&request_with(fits + 1, asks_for_dnr), &mut pool, &c).is_none());
        assert_eq!(pool.held(), 0);
    }
}

#[test]
fn dnr_options_go_out_only_when_the_oro_asks() {
    let mut c = cfg();
    c.dnr = vec![vec![0, 1, 0xaa], vec![0, 3, 0xbb]];
    let dnr_values = |reply: &Message| -> Vec<Vec<u8>> {
        reply
            .options
            .iter()
            .filter(|(code, _)| *code == 144)
            .map(|(_, value)| value.clone())
            .collect()
    };
    let duid = b"dnr-client";

    let mut pool = Lease6Pool::new(&c);
    let plain = answer(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
    assert!(dnr_values(&plain).is_empty());

    let mut asking = solicit(duid, [0, 0, 0, 2]);
    asking.options.push((OPT_ORO, vec![0, 23, 0, 144]));
    let advertise = answer(&asking, &mut pool, &c).unwrap();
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

    let information = Message {
        msg_type: INFORMATION_REQUEST,
        txid: [4, 5, 6],
        options: vec![(OPT_ORO, vec![0, 144])],
    };
    let reply = answer(&information, &mut pool, &c).unwrap();
    assert_eq!(dnr_values(&reply), c.dnr);

    c.dnr.clear();
    assert!(dnr_values(&answer(&asking, &mut pool, &c).unwrap()).is_empty());
}

#[test]
fn solicit_advertises_request_replies() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);

    let advertised = answer(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
    assert_eq!(advertised.msg_type, ADVERTISE);
    assert_eq!(advertised.txid, [1, 2, 3]);
    assert_eq!(advertised.option(OPT_CLIENT_ID), Some(b"duid-a".as_slice()));
    assert_eq!(
        advertised.option(OPT_SERVER_ID),
        Some(c.server_duid.as_slice())
    );
    let address = assigned_address(&advertised);
    assert_eq!(address, "2001:db8::100".parse::<Ipv6Addr>().unwrap());

    let request = about_address(REQUEST, b"duid-a", [1, 0, 0, 1], address, &c);
    let reply = answer(&request, &mut pool, &c).unwrap();
    assert_eq!(reply.msg_type, REPLY);
    assert_eq!(pool.active(), 1);

    let mut changed = c.clone();
    changed.dns = vec!["2001:db8::53".parse().unwrap()];
    pool.reconfigure(&changed).unwrap();
    assert_eq!(pool.active(), 1);
    let other = answer(&solicit(b"duid-b", [2, 0, 0, 2]), &mut pool, &changed).unwrap();
    assert_ne!(assigned_address(&other), address);
}

#[test]
fn only_a_reply_that_binds_leaves_a_lease_file_write() {
    let dir = ScratchDir::new();
    let path = dir.join("lease6-take.txt");
    let mut c = cfg();
    c.lease_file = Some(path.clone());
    let mut pool = Lease6Pool::new(&c);

    let advertised = answer(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
    assert!(
        pool.take_save().is_none(),
        "광고만으로는 임대 파일을 쓰지 않습니다"
    );
    let address = assigned_address(&advertised);
    let request = about_address(REQUEST, b"duid-a", [1, 0, 0, 1], address, &c);
    assert_eq!(answer(&request, &mut pool, &c).unwrap().msg_type, REPLY);
    pool.take_save()
        .expect("주소를 묶은 응답 앞에는 임대 파일 쓰기가 있어야 합니다")
        .write()
        .unwrap();
    assert!(pool.take_save().is_none());
    assert_eq!(Lease6Pool::new(&c).active(), 1);
}

#[test]
/// RFC 9915.
fn information_request_gets_dns_servers() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let mut info = Message {
        msg_type: INFORMATION_REQUEST,
        txid: [7, 7, 7],
        options: vec![(OPT_CLIENT_ID, b"stateless".to_vec())],
    };
    let reply = answer(&info, &mut pool, &c).unwrap();
    assert_eq!(reply.msg_type, REPLY);
    assert_eq!(reply.txid, [7, 7, 7]);
    assert_eq!(reply.option(OPT_SERVER_ID), Some(c.server_duid.as_slice()));
    assert_eq!(reply.option(OPT_CLIENT_ID), Some(b"stateless".as_slice()));
    assert_eq!(
        reply.option(OPT_DNS_SERVERS),
        Some(c.dns[0].octets().as_slice())
    );
    assert_eq!(pool.held(), 0);

    let anonymous = Message {
        msg_type: INFORMATION_REQUEST,
        txid: [8, 8, 8],
        options: Vec::new(),
    };
    assert!(answer(&anonymous, &mut pool, &c).is_some());

    info.options.push((OPT_SERVER_ID, b"someone-else".to_vec()));
    assert!(answer(&info, &mut pool, &c).is_none());
    info.options.pop();
    info.options.push((OPT_SERVER_ID, c.server_duid.clone()));
    assert!(answer(&info, &mut pool, &c).is_some());
    for code in [OPT_IA_NA, OPT_IA_TA, OPT_IA_PD] {
        info.options.push((code, vec![0; 12]));
        assert!(answer(&info, &mut pool, &c).is_none(), "{code}");
        info.options.pop();
    }
}

#[test]
fn request_commits_the_address_advertised_to_each_duid() {
    let mut c = cfg();
    c.range_end = c.range_start;
    let mut pool = Lease6Pool::new(&c);

    let advertised = answer(&solicit(b"duid-a", [1, 0, 0, 1]), &mut pool, &c).unwrap();
    let address = assigned_address(&advertised);

    let exhausted = answer(&solicit(b"duid-b", [2, 0, 0, 2]), &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(&exhausted),
        Some(STATUS_NO_ADDRS_AVAIL),
        "점유된 주소를 중복 광고하지 말고 명시적으로 고갈을 알려야 합니다"
    );

    let request = about_address(REQUEST, b"duid-a", [1, 0, 0, 1], address, &c);
    let reply = answer(&request, &mut pool, &c).unwrap();
    assert_eq!(assigned_address(&reply), address);
    assert_eq!(pool.by_address()[0].ip, address);
}

#[test]
fn request_and_release_require_the_owned_ia_address() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"duid-owned";
    let iaid = [7, 0, 0, 1];
    let advertised = answer(&solicit(duid, iaid), &mut pool, &c).unwrap();
    let address = assigned_address(&advertised);
    let wrong = Ipv6Addr::from(u128::from(address) + 1);
    let mut send = |msg_type: u8, address: Ipv6Addr| {
        let message = about_address(msg_type, duid, iaid, address, &c);
        let reply = answer(&message, &mut pool, &c).unwrap();
        assert_eq!(reply.msg_type, REPLY);
        (reply, pool.active())
    };

    let (reply, active) = send(REQUEST, wrong);
    assert_eq!(ia_status(&reply), Some(STATUS_NO_ADDRS_AVAIL));
    assert_eq!(active, 0);
    let (reply, active) = send(REQUEST, address);
    assert_eq!(assigned_address(&reply), address);
    assert_eq!(active, 1);

    let (reply, active) = send(RENEW, wrong);
    assert_eq!(ia_status(&reply), Some(STATUS_NO_BINDING));
    assert_eq!(active, 1);
    let (reply, active) = send(RENEW, address);
    assert_eq!(assigned_address(&reply), address);
    assert_eq!(active, 1);

    let (reply, active) = send(RELEASE, wrong);
    assert_eq!(ia_status(&reply), Some(STATUS_NO_BINDING));
    assert_eq!(active, 1);
    let (reply, active) = send(RELEASE, address);
    assert_eq!(
        reply.option(OPT_STATUS_CODE),
        Some(STATUS_SUCCESS.to_be_bytes().as_slice())
    );
    assert_eq!(active, 0);
}

#[test]
fn an_address_that_is_only_offered_cannot_be_renewed_released_or_declined() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"duid-offered";
    let iaid = [7, 0, 0, 1];
    let advertised = answer(&solicit(duid, iaid), &mut pool, &c).unwrap();
    let address = assigned_address(&advertised);
    for msg_type in [RENEW, RELEASE, DECLINE] {
        let message = about_address(msg_type, duid, iaid, address, &c);
        let reply = answer(&message, &mut pool, &c).unwrap();
        assert_eq!(ia_status(&reply), Some(STATUS_NO_BINDING));
        assert_eq!(pool.active(), 0);
    }
    let request = about_address(REQUEST, duid, iaid, address, &c);
    let reply = answer(&request, &mut pool, &c).unwrap();
    assert_eq!(assigned_address(&reply), address);
    assert_eq!(pool.active(), 1);
}

#[test]
fn address_messages_require_one_well_formed_ia_na() {
    let c = cfg();
    let address = "2001:db8::100".parse().unwrap();
    let mut truncated_nested = vec![0; 12];
    truncated_nested.extend_from_slice(&OPT_IA_ADDR.to_be_bytes());
    truncated_nested.extend_from_slice(&24u16.to_be_bytes());
    truncated_nested.extend_from_slice(&[0; 8]);
    let (_, mut multiple_address_hints) = ia_na_option([0, 0, 0, 1], address);
    multiple_address_hints.extend_from_slice(&ia_addr_option("2001:db8::101".parse().unwrap()));
    let (_, mut truncated_address_suboption) = ia_na_option([0, 0, 0, 1], address);
    truncated_address_suboption[14..16].copy_from_slice(&26u16.to_be_bytes());
    truncated_address_suboption.extend_from_slice(&[0, 1]);
    let (_, mut short_address) = ia_na_option([0, 0, 0, 1], address);
    short_address[14..16].copy_from_slice(&23u16.to_be_bytes());
    short_address.pop();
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
            (OPT_CLIENT_ID, b"short-address".to_vec()),
            (OPT_IA_NA, short_address),
        ],
        vec![
            (OPT_CLIENT_ID, b"duplicate-client".to_vec()),
            (OPT_CLIENT_ID, b"duplicate-client".to_vec()),
            (OPT_IA_NA, vec![0; 12]),
        ],
        vec![(OPT_IA_NA, vec![0; 12])],
    ] {
        let request = Message {
            msg_type: SOLICIT,
            txid: [1, 2, 3],
            options,
        };
        assert!(answer(&request, &mut Lease6Pool::new(&c), &c).is_none());
    }

    let multiple_hints = Message {
        msg_type: SOLICIT,
        txid: [1, 2, 3],
        options: vec![
            (OPT_CLIENT_ID, b"multiple-address-hints".to_vec()),
            (OPT_IA_NA, multiple_address_hints),
        ],
    };
    assert!(answer(&multiple_hints, &mut Lease6Pool::new(&c), &c).is_some());
}

#[test]
fn request_requires_one_server_id() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"duplicate-server";
    let iaid = [4, 0, 0, 1];
    let advertised = answer(&solicit(duid, iaid), &mut pool, &c).unwrap();
    let mut request = about_address(REQUEST, duid, iaid, assigned_address(&advertised), &c);

    let ours = request.options.pop().unwrap();
    assert!(answer(&request, &mut pool, &c).is_none());
    request.options.push((OPT_SERVER_ID, b"another".to_vec()));
    assert!(answer(&request, &mut pool, &c).is_none());
    request.options.pop();
    request.options.extend([ours.clone(), ours]);
    assert!(answer(&request, &mut pool, &c).is_none());
    assert_eq!(pool.active(), 0);
    request.options.pop();
    assert!(answer(&request, &mut pool, &c).is_some());
    assert_eq!(pool.active(), 1);
}

#[test]
fn same_duid_can_hold_distinct_iaids() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"multi-interface-client";

    let first = answer(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
    let second = answer(&solicit(duid, [0, 0, 0, 2]), &mut pool, &c).unwrap();
    assert_ne!(
        assigned_address(&first),
        assigned_address(&second),
        "DUID만 키로 쓰면 서로 다른 인터페이스의 IA가 같은 offer로 합쳐집니다"
    );
}

#[test]
fn request_cannot_switch_the_offered_iaid() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"iaid-switch";
    let advertised = answer(&solicit(duid, [0, 0, 0, 1]), &mut pool, &c).unwrap();
    let address = assigned_address(&advertised);

    let request = about_address(REQUEST, duid, [0, 0, 0, 2], address, &c);
    let reply = answer(&request, &mut pool, &c).unwrap();
    assert_eq!(ia_status(&reply), Some(STATUS_NO_ADDRS_AVAIL));
    assert_eq!(pool.active(), 0);
}

#[test]
fn a_request_without_an_address_hint_commits_the_offer() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"no-hint";
    let iaid = [0, 0, 0, 3];
    let advertised = answer(&solicit(duid, iaid), &mut pool, &c).unwrap();
    let address = assigned_address(&advertised);
    let mut request = about_address(REQUEST, duid, iaid, address, &c);
    request.options[1] = empty_ia_na(iaid);

    let reply = answer(&request, &mut pool, &c).unwrap();
    assert_eq!(assigned_address(&reply), address);
    assert_eq!(pool.active(), 1);
}

#[test]
fn solicit_handles_multiple_identity_associations() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let mut request = solicit(b"multi-ia", [0, 0, 0, 1]);
    request.options.push(empty_ia_na([0, 0, 0, 2]));

    let advertised = answer(&request, &mut pool, &c).unwrap();
    let [(first, address), (second, other)] = assigned_ias(&advertised)[..] else {
        panic!("IA 둘에 주소가 있어야 합니다");
    };
    assert_eq!([first, second], [[0, 0, 0, 1], [0, 0, 0, 2]]);
    assert_ne!(address, other);
}

#[test]
fn multiple_identity_associations_have_independent_lifecycles() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"multi-ia-lifecycle";
    let mut solicit_message = solicit(duid, [0, 0, 0, 1]);
    solicit_message.options.push(empty_ia_na([0, 0, 0, 2]));
    let advertised = answer(&solicit_message, &mut pool, &c).unwrap();
    let assigned = assigned_ias(&advertised);
    assert_eq!(assigned.len(), 2);

    let mut request = about_address(REQUEST, duid, assigned[0].0, assigned[0].1, &c);
    request
        .options
        .push(ia_na_option(assigned[1].0, assigned[1].1));
    for msg_type in [REQUEST, RENEW] {
        request.msg_type = msg_type;
        let reply = answer(&request, &mut pool, &c).unwrap();
        assert_eq!(assigned_ias(&reply), assigned);
        assert_eq!(pool.active(), 2);
    }

    let release = about_address(RELEASE, duid, assigned[0].0, assigned[0].1, &c);
    let released = answer(&release, &mut pool, &c).unwrap();
    assert_eq!(
        released.option(OPT_STATUS_CODE),
        Some(STATUS_SUCCESS.to_be_bytes().as_slice())
    );
    assert_eq!(pool.active(), 1);
    assert_eq!(pool.by_address()[0].iaid, assigned[1].0);
    assert_eq!(pool.by_address()[0].ip, assigned[1].1);
}

#[test]
fn an_ia_that_cannot_be_served_leaves_the_others_in_its_message_alone() {
    let c = cfg();
    let duid = b"one-of-two";
    let (known, unknown) = ([0, 0, 0, 1], [0, 0, 0, 2]);
    let ia_statuses = |message: &Message| -> Vec<([u8; 4], u16)> {
        let ias = message.options.iter();
        let ias = ias.filter(|(code, _)| *code == OPT_IA_NA);
        ias.filter_map(|(_, ia)| {
            let (_, status) = Options(&ia[12..])
                .flatten()
                .find(|(code, _)| *code == OPT_STATUS_CODE)?;
            let status = u16::from_be_bytes(status.try_into().unwrap());
            Some((ia[..4].try_into().unwrap(), status))
        })
        .collect()
    };
    for (msg_type, refused) in [
        (REQUEST, STATUS_NO_ADDRS_AVAIL),
        (RENEW, STATUS_NO_BINDING),
        (REBIND, STATUS_NO_BINDING),
        (RELEASE, STATUS_NO_BINDING),
        (DECLINE, STATUS_NO_BINDING),
    ] {
        for known_first in [true, false] {
            let mut pool = Lease6Pool::new(&c);
            let address = match msg_type {
                REQUEST => {
                    let offered = answer(&solicit(duid, known), &mut pool, &c).unwrap();
                    assigned_address(&offered)
                }
                _ => lease(duid, known, &mut pool, &c),
            };
            let mut request = match msg_type {
                REBIND => to_every_server(msg_type, duid, known, address),
                _ => about_address(msg_type, duid, known, address, &c),
            };
            let at = if known_first {
                request.options.len()
            } else {
                1
            };
            request.options.insert(at, ia_na_option(unknown, address));

            let reply = answer(&request, &mut pool, &c).unwrap();
            let ends = matches!(msg_type, RELEASE | DECLINE);
            let assigned = [(known, address)];
            let assigned = if ends { &[][..] } else { &assigned };
            assert_eq!(assigned_ias(&reply), assigned, "{msg_type}");
            assert_eq!(ia_statuses(&reply), [(unknown, refused)], "{msg_type}");
            assert_eq!(pool.active(), usize::from(!ends), "{msg_type}");
        }
    }
}

#[test]
/// RFC 9915.
fn solicit_with_server_id_is_discarded() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let mut request = solicit(b"server-id-in-solicit", [0, 0, 0, 1]);
    request.options.push((OPT_SERVER_ID, c.server_duid.clone()));

    assert!(answer(&request, &mut pool, &c).is_none());
    assert_eq!(pool.held(), 0);
}

#[test]
fn a_declined_address_goes_to_no_device() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let (duid, iaid) = (b"found-a-duplicate", [0, 0, 0, 1]);
    let declined = lease(duid, iaid, &mut pool, &c);

    let decline = about_address(DECLINE, duid, iaid, declined, &c);
    let reply = answer(&decline, &mut pool, &c).unwrap();
    assert_eq!(reply.msg_type, REPLY);
    assert_eq!(status(&reply), Some(STATUS_SUCCESS));
    assert!(reply.option(OPT_IA_NA).is_none() && reply.option(OPT_DNS_SERVERS).is_none());
    assert_eq!(pool.active(), 0);

    let again = lease(duid, iaid, &mut pool, &c);
    let other = lease(b"another-device", iaid, &mut pool, &c);
    assert!(again != declined && other != declined);
    let third = answer(&solicit(b"third-device", iaid), &mut pool, &c).unwrap();
    assert_eq!(
        ia_status(&third),
        Some(STATUS_NO_ADDRS_AVAIL),
        "다른 기기가 쓰는 주소는 범위가 비어도 내주지 않습니다"
    );
}

#[test]
fn a_decline_takes_only_the_ias_own_lease() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let (duid, iaid) = (b"declining", [0, 0, 0, 1]);
    let address = lease(duid, iaid, &mut pool, &c);
    let mut decline = about_address(DECLINE, duid, iaid, address, &c);

    let ours = decline.options.pop().unwrap();
    assert!(answer(&decline, &mut pool, &c).is_none());
    decline.options.push((OPT_SERVER_ID, b"another".to_vec()));
    assert!(answer(&decline, &mut pool, &c).is_none());
    decline.options.pop();
    decline.options.push(ours);

    let wrong = Ipv6Addr::from(u128::from(address) + 1);
    for (iaid, address) in [([0, 0, 0, 2], address), (iaid, wrong)] {
        let other = about_address(DECLINE, duid, iaid, address, &c);
        let reply = answer(&other, &mut pool, &c).unwrap();
        assert_eq!(status(&reply), Some(STATUS_SUCCESS));
        assert_eq!(ia_status(&reply), Some(STATUS_NO_BINDING));
    }
    assert_eq!(
        pool.active(),
        1,
        "다른 IA 나 다른 주소로 보낸 DECLINE 은 임대를 지우지 않습니다"
    );
    assert!(answer(&decline, &mut pool, &c).is_some());
    assert_eq!(pool.active(), 0);
}

#[test]
fn rebind_extends_the_leases_this_server_holds() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let (duid, iaid) = (b"rebinding", [0, 0, 0, 1]);
    let address = lease(duid, iaid, &mut pool, &c);
    let mut longer = c.clone();
    longer.lease_secs = 7_200;
    pool.reconfigure(&longer).unwrap();

    let mut rebind = to_every_server(REBIND, duid, iaid, address);
    let reply = answer(&rebind, &mut pool, &longer).unwrap();
    assert_eq!(reply.msg_type, REPLY);
    assert_eq!(assigned_address(&reply), address);
    assert_eq!(ia_lifetimes(&reply).3, longer.lease_secs);
    assert_eq!(
        reply.option(OPT_DNS_SERVERS),
        Some(longer.dns[0].octets().as_slice())
    );
    let ends = unix_now() + u64::from(longer.lease_secs);
    assert!(
        (ends - 5..=ends + 5).contains(&pool.by_address()[0].expiry_unix),
        "REBIND 는 임대를 새 수명만큼 늘려야 합니다"
    );

    rebind
        .options
        .push((OPT_SERVER_ID, longer.server_duid.clone()));
    assert!(answer(&rebind, &mut pool, &longer).is_none());
}

#[test]
fn rebind_answers_only_for_addresses_in_the_range() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let duid = b"rebinding";
    let held = lease(duid, [0, 0, 0, 1], &mut pool, &c);
    let elsewhere = "2001:db8::200".parse().unwrap();

    let foreign = to_every_server(REBIND, duid, [0, 0, 0, 2], elsewhere);
    assert!(answer(&foreign, &mut pool, &c).is_none());

    let taken = to_every_server(REBIND, b"another-device", [0, 0, 0, 1], held);
    let reply = answer(&taken, &mut pool, &c).unwrap();
    assert_eq!(ia_status(&reply), Some(STATUS_NO_BINDING));

    let mut both = to_every_server(REBIND, duid, [0, 0, 0, 1], held);
    both.options.push(ia_na_option([0, 0, 0, 2], elsewhere));
    let reply = answer(&both, &mut pool, &c).unwrap();
    assert_eq!(assigned_ias(&reply), [([0, 0, 0, 1], held)]);
    assert_eq!(
        reply
            .options
            .iter()
            .filter(|(code, _)| *code == OPT_IA_NA)
            .count(),
        1,
        "다른 서버의 IA 는 응답에 담지 않습니다"
    );
    assert_eq!(pool.active(), 1);
}

#[test]
fn confirm_says_whether_the_addresses_are_on_this_link() {
    let c = cfg();
    let mut pool = Lease6Pool::new(&c);
    let confirm = |addresses: &[&str]| {
        let mut message = Message {
            msg_type: CONFIRM,
            txid: [9, 9, 9],
            options: vec![(OPT_CLIENT_ID, b"moving".to_vec())],
        };
        for (iaid, address) in (1u32..).zip(addresses) {
            let ia = ia_na_option(iaid.to_be_bytes(), address.parse().unwrap());
            message.options.push(ia);
        }
        message
    };
    let mut confirmed = |message: &Message| {
        let reply = answer(message, &mut pool, &c)?;
        assert_eq!(reply.msg_type, REPLY);
        assert_eq!(reply.option(OPT_SERVER_ID), Some(c.server_duid.as_slice()));
        assert_eq!(reply.option(OPT_CLIENT_ID), Some(b"moving".as_slice()));
        assert!(reply.option(OPT_IA_NA).is_none() && reply.option(OPT_DNS_SERVERS).is_none());
        status(&reply)
    };

    let same_subnet = confirm(&["2001:db8::100", "2001:db8::8000:0:0:1"]);
    assert_eq!(confirmed(&same_subnet), Some(STATUS_SUCCESS));
    let next_subnet = confirm(&["2001:db8::100", "2001:db8:0:1::100"]);
    assert_eq!(confirmed(&next_subnet), Some(STATUS_NOT_ON_LINK));

    let mut without_address = confirm(&[]);
    without_address.options.push(empty_ia_na([0, 0, 0, 1]));
    assert_eq!(
        confirmed(&without_address),
        None,
        "주소가 없으면 답하지 않습니다"
    );
    let mut named = confirm(&["2001:db8::100"]);
    named.options.push((OPT_SERVER_ID, c.server_duid.clone()));
    assert_eq!(confirmed(&named), None);
    named.options.drain(..1);
    named.options.pop();
    assert_eq!(confirmed(&named), None, "CLIENT_ID 가 없는 CONFIRM");
    assert_eq!(pool.held(), 0);
}
