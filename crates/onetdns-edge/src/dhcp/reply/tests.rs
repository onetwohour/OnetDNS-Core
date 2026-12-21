use super::*;
use crate::dhcp::message::{OPT_CLIENT_ID, OPT_END};
use crate::dhcp::testing::{cfg, discover, request, with_client_id};
use crate::dhcp::ClientIdentity;

#[test]
fn pxe_boot_options_in_ack() {
    let mut c = cfg();
    c.tftp_server = Some(Ipv4Addr::new(192, 168, 1, 5));
    c.boot_file = Some("pxelinux.0".to_string());
    let mut pool = LeasePool::new(&c);
    let mut req = discover([1, 2, 3, 4, 5, 6]);
    req.options = vec![
        (OPT_MSG_TYPE, vec![REQUEST]),
        (OPT_REQUESTED_IP, [192, 168, 1, 100].to_vec()),
    ];
    let ack = handle(&req, &mut pool, &c).unwrap();
    assert_eq!(ack.msg_type(), Some(ACK));

    assert_eq!(ack.siaddr, Ipv4Addr::new(192, 168, 1, 5));
    assert_eq!(ack.option(OPT_BOOTFILE), Some(b"pxelinux.0".as_slice()));
}

#[test]
fn distinct_client_identifiers_on_one_mac_get_distinct_bindings() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1];
    let first_id = [0, b'f', b'i', b'r', b's', b't'];
    let second_id = [0, b's', b'e', b'c', b'o', b'n', b'd'];

    let first_discover = with_client_id(discover(mac), &first_id);
    let first_offer = handle(&first_discover, &mut pool, &c).unwrap();
    assert!(first_offer.option(OPT_CLIENT_ID).is_none());
    let first_request = with_client_id(
        request(mac, first_offer.yiaddr.octets(), Some(c.server_ip.octets())),
        &first_id,
    );
    let first_ack = handle(&first_request, &mut pool, &c).unwrap();
    assert_eq!(first_ack.msg_type(), Some(ACK));
    assert!(first_ack.option(OPT_CLIENT_ID).is_none());

    let second_offer = handle(&with_client_id(discover(mac), &second_id), &mut pool, &c)
        .expect("두 번째 식별자에도 주소를 제안해야");
    assert_ne!(second_offer.yiaddr, first_offer.yiaddr);
}

#[test]
fn one_client_identifier_across_macs_keeps_one_binding() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let client_id = [0, b's', b't', b'a', b'b', b'l', b'e'];
    let first_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1];
    let second_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 2];

    let first_discover = with_client_id(discover(first_mac), &client_id);
    let first_offer = handle(&first_discover, &mut pool, &c).unwrap();
    let first_request = with_client_id(
        request(
            first_mac,
            first_offer.yiaddr.octets(),
            Some(c.server_ip.octets()),
        ),
        &client_id,
    );
    assert_eq!(
        handle(&first_request, &mut pool, &c).unwrap().msg_type(),
        Some(ACK)
    );

    let moved_offer = handle(
        &with_client_id(discover(second_mac), &client_id),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(moved_offer.yiaddr, first_offer.yiaddr);
}

#[test]
fn release_uses_client_identifier_instead_of_mac() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1];
    let owner = [0, b'o', b'w', b'n', b'e', b'r'];
    let other = [0, b'o', b't', b'h', b'e', b'r'];
    let ip = Ipv4Addr::new(192, 168, 1, 100);

    let owner_discover = with_client_id(discover(mac), &owner);
    let offer = handle(&owner_discover, &mut pool, &c).unwrap();
    let owner_request = with_client_id(
        request(mac, offer.yiaddr.octets(), Some(c.server_ip.octets())),
        &owner,
    );
    assert_eq!(
        handle(&owner_request, &mut pool, &c).unwrap().msg_type(),
        Some(ACK)
    );

    let mut release = discover(mac);
    release.options[0].1[0] = RELEASE;
    release
        .options
        .push((OPT_SERVER_ID, c.server_ip.octets().to_vec()));
    release.ciaddr = ip;
    let release = with_client_id(release, &other);
    assert!(handle(&release, &mut pool, &c).is_none());
    assert_eq!(
        pool.active(),
        1,
        "다른 식별자가 기존 임대를 지우면 안 됩니다"
    );

    let renew = with_client_id(request(mac, ip.octets(), None), &owner);
    assert_eq!(handle(&renew, &mut pool, &c).unwrap().msg_type(), Some(ACK));
}

#[test]
/// The lease already holds its address, so selecting it needs no offer; any other address does.
fn a_selecting_request_for_the_leased_address_needs_no_offer() {
    let c = cfg();
    let mac = [1, 2, 3, 4, 5, 6];
    let ip = Ipv4Addr::new(192, 168, 1, 100);
    let mut pool = LeasePool::new(&c);
    assert!(pool.commit(&ClientIdentity::Hardware(mac), mac, u32::from(ip), None,));

    let server = Some(c.server_ip.octets());
    let ack = handle(&request(mac, ip.octets(), server), &mut pool, &c).unwrap();
    assert_eq!((ack.msg_type(), ack.yiaddr), (Some(ACK), ip));
    let other = handle(&request(mac, [192, 168, 1, 101], server), &mut pool, &c).unwrap();
    assert_eq!(other.msg_type(), Some(NAK));
}

#[test]
fn reply_envelope_preserves_ack_address_and_hardens_relay_nak() {
    let c = cfg();
    let mut req = request([1, 2, 3, 4, 5, 6], [192, 168, 1, 100], None);
    req.ciaddr = Ipv4Addr::new(192, 168, 1, 100);

    let ack = build_reply(&req, ACK, req.ciaddr, &c);
    assert_eq!(ack.ciaddr, req.ciaddr);

    req.giaddr = Ipv4Addr::new(192, 168, 2, 1);
    req.flags = 0;
    let nak = build_reply(&req, NAK, Ipv4Addr::UNSPECIFIED, &c);
    assert_eq!(nak.ciaddr, Ipv4Addr::UNSPECIFIED);
    assert_eq!(nak.siaddr, Ipv4Addr::UNSPECIFIED);
    assert_ne!(nak.flags & BROADCAST_FLAG, 0);
}

#[test]
/// An address from another server on this subnet gets no reply; one off the subnet, or a client
/// with a record here, gets a NAK.
fn unknown_client_on_same_subnet_outside_pool_gets_no_reply() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let stranger = [3, 3, 3, 3, 3, 3];
    assert!(
        handle(&request(stranger, [192, 168, 1, 50], None), &mut pool, &c).is_none(),
        "같은 망의 다른 서버가 준 주소에 NAK를 보내면 그 기기가 주소를 버립니다"
    );
    let wrong_network = handle(&request(stranger, [172, 30, 1, 6], None), &mut pool, &c)
        .expect("망 밖의 주소는 잘못된 망이라고 알려야 합니다");
    assert_eq!(wrong_network.msg_type(), Some(NAK));

    let known = [4, 4, 4, 4, 4, 4];
    let ack = handle(&request(known, [192, 168, 1, 100], None), &mut pool, &c).unwrap();
    assert_eq!(ack.msg_type(), Some(ACK));
    let moved = handle(&request(known, [192, 168, 1, 50], None), &mut pool, &c)
        .expect("기록이 있는 클라이언트에게는 거절을 알려야 합니다");
    assert_eq!(moved.msg_type(), Some(NAK));
}

#[test]
/// Granting it would put two clients on one address.
fn request_for_ip_leased_to_other_mac_is_nak() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let a = [1, 1, 1, 1, 1, 1];
    let b = [2, 2, 2, 2, 2, 2];
    let ip = [192, 168, 1, 100];
    let ack_a = handle(&request(a, ip, None), &mut pool, &c).unwrap();
    assert_eq!(ack_a.msg_type(), Some(ACK));
    let reply_b = handle(&request(b, ip, None), &mut pool, &c).unwrap();
    assert_eq!(reply_b.msg_type(), Some(NAK));
}

#[test]
fn request_rejects_other_offer_and_declined_address() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let offer_owner = [1, 1, 1, 1, 1, 1];
    let decline_owner = [3, 3, 3, 3, 3, 3];
    let intruder = [2, 2, 2, 2, 2, 2];
    let offered = u32::from(Ipv4Addr::new(192, 168, 1, 100));
    let declined = u32::from(Ipv4Addr::new(192, 168, 1, 101));
    let offer_identity = ClientIdentity::Hardware(offer_owner);
    let decline_identity = ClientIdentity::Hardware(decline_owner);
    assert!(pool.hold_offer(&offer_identity, 1, offered));
    assert!(pool.hold_offer(&decline_identity, 2, declined));
    pool.decline(&decline_identity, declined);

    let offered_reply = handle(
        &request(intruder, Ipv4Addr::from(offered).octets(), None),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(offered_reply.msg_type(), Some(NAK));

    let declined_reply = handle(
        &request(intruder, Ipv4Addr::from(declined).octets(), None),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(declined_reply.msg_type(), Some(NAK));

    let reserved_client = [4, 4, 4, 4, 4, 4];
    let conflict_owner = [5, 5, 5, 5, 5, 5];
    let reserved = u32::from(Ipv4Addr::new(192, 168, 1, 102));
    pool.add_reservation(ClientIdentity::Hardware(reserved_client), reserved, None)
        .unwrap()
        .write()
        .unwrap();
    let conflict_identity = ClientIdentity::Hardware(conflict_owner);
    assert!(pool.hold_offer(&conflict_identity, 3, reserved));
    pool.decline(&conflict_identity, reserved);
    let reserved_reply = handle(
        &request(reserved_client, Ipv4Addr::from(reserved).octets(), None),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(reserved_reply.msg_type(), Some(NAK));
}

#[test]
fn request_with_foreign_server_id_is_ignored() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [3, 3, 3, 3, 3, 3];

    let offer = handle(&discover(mac), &mut pool, &c).unwrap();
    assert_eq!(offer.msg_type(), Some(OFFER));
    let offered = offer.yiaddr.octets();

    let foreign = handle(&request(mac, offered, Some([10, 0, 0, 9])), &mut pool, &c);
    assert!(foreign.is_none());

    let mine = handle(
        &request(mac, offered, Some([192, 168, 1, 1])),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(mine.msg_type(), Some(ACK));
}

#[test]
fn discover_offers_request_acks() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [1, 2, 3, 4, 5, 6];

    let offer = handle(&discover(mac), &mut pool, &c).unwrap();
    assert_eq!(offer.msg_type(), Some(OFFER));
    assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    assert_eq!(offer.option(OPT_ROUTER), Some([192, 168, 1, 1].as_slice()));

    let mut req = discover(mac);
    req.options = vec![
        (OPT_MSG_TYPE, vec![REQUEST]),
        (OPT_REQUESTED_IP, offer.yiaddr.octets().to_vec()),
    ];
    let ack = handle(&req, &mut pool, &c).unwrap();
    assert_eq!(ack.msg_type(), Some(ACK));
    assert_eq!(ack.yiaddr, Ipv4Addr::new(192, 168, 1, 100));
    assert_eq!(pool.active(), 1);
}

#[test]
fn out_of_range_request_naks() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mut req = discover([9, 9, 9, 9, 9, 9]);
    req.options = vec![
        (OPT_MSG_TYPE, vec![REQUEST]),
        (
            OPT_REQUESTED_IP,
            Ipv4Addr::new(10, 0, 0, 5).octets().to_vec(),
        ),
    ];
    let nak = handle(&req, &mut pool, &c).unwrap();
    assert_eq!(nak.msg_type(), Some(NAK));
}

#[test]
fn reservation_honored_in_offer_and_request() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    let mac = [0xaa, 0, 0, 0, 0, 0x10];
    let identity = ClientIdentity::Hardware(mac);

    let pinned = u32::from(Ipv4Addr::new(192, 168, 1, 200));
    pool.add_reservation(identity, pinned, Some("printer".into()))
        .unwrap()
        .write()
        .unwrap();

    let offer = handle(&discover(mac), &mut pool, &c).unwrap();
    assert_eq!(offer.msg_type(), Some(OFFER));
    assert_eq!(offer.yiaddr, Ipv4Addr::new(192, 168, 1, 200));

    let mut req = discover(mac);
    req.options = vec![
        (OPT_MSG_TYPE, vec![REQUEST]),
        (OPT_REQUESTED_IP, offer.yiaddr.octets().to_vec()),
        (OPT_SERVER_ID, c.server_ip.octets().to_vec()),
    ];
    let ack = handle(&req, &mut pool, &c).unwrap();
    assert_eq!(ack.msg_type(), Some(ACK));
    assert_eq!(ack.yiaddr, Ipv4Addr::new(192, 168, 1, 200));
}

#[test]
fn other_client_requesting_reserved_ip_naks() {
    let c = cfg();
    let mut pool = LeasePool::new(&c);
    pool.add_reservation(
        ClientIdentity::Hardware([0xaa, 0, 0, 0, 0, 1]),
        u32::from(Ipv4Addr::new(192, 168, 1, 101)),
        None,
    )
    .unwrap()
    .write()
    .unwrap();
    let mut req = discover([0xbb, 0, 0, 0, 0, 2]);
    req.options = vec![
        (OPT_MSG_TYPE, vec![REQUEST]),
        (OPT_REQUESTED_IP, [192, 168, 1, 101].to_vec()),
    ];
    let nak = handle(&req, &mut pool, &c).unwrap();
    assert_eq!(nak.msg_type(), Some(NAK));
}

#[test]
fn ack_carries_domain_and_tftp_server_name() {
    let mut c = cfg();
    c.domain_name = Some("lan".into());
    c.tftp_server = Some(Ipv4Addr::new(192, 168, 1, 5));
    let mut pool = LeasePool::new(&c);
    let offer = handle(&discover([1, 2, 3, 4, 5, 6]), &mut pool, &c).unwrap();
    assert_eq!(offer.option(OPT_DOMAIN_NAME), Some(b"lan".as_slice()));
    assert_eq!(
        offer.option(OPT_TFTP_SERVER_NAME),
        Some(b"192.168.1.5".as_slice())
    );
}

/// The option 162 fragments of an encoded reply, in order.
fn dnr_fragments(reply: &DhcpMessage) -> Vec<Vec<u8>> {
    let wire = reply.encode();
    let mut fragments = Vec::new();
    let mut offset = FIXED_LEN + MAGIC.len();
    while wire[offset] != OPT_END {
        let len = usize::from(wire[offset + 1]);
        if wire[offset] == crate::dnr::OPTION_V4_DNR {
            fragments.push(wire[offset + 2..offset + 2 + len].to_vec());
        }
        offset += 2 + len;
    }
    fragments
}

fn asking_for_dnr(mut req: DhcpMessage, max_message: Option<u16>) -> DhcpMessage {
    req.options
        .push((OPT_PARAMETER_REQUEST_LIST, vec![1, 3, 6, 162]));
    if let Some(size) = max_message {
        req.options
            .push((OPT_MAX_MESSAGE_SIZE, size.to_be_bytes().to_vec()));
    }
    DhcpMessage::parse(&req.encode()).expect("유효한 요청")
}

#[test]
fn dnr_goes_out_only_when_the_parameter_request_list_asks() {
    let mut c = cfg();
    let dot = crate::dnr::Instance {
        priority: 3,
        adn: Box::from(&b"\x03dns\x07example\x00"[..]),
        addrs: c.dns.clone(),
        params: Box::from(&b"\x00\x01\x00\x04\x03dot\x00\x03\x00\x02\x03\x55"[..]),
    };
    c.dnr = vec![dot.dhcp4().unwrap()];
    // Length, priority 3, the 13-byte ADN, one address, then alpn dot and port 853.
    let mut expected = vec![0, 35, 0, 3, 13];
    expected.extend_from_slice(b"\x03dns\x07example\x00");
    expected.extend_from_slice(&[4, 192, 168, 1, 1]);
    expected.extend_from_slice(b"\x00\x01\x00\x04\x03dot\x00\x03\x00\x02\x03\x55");
    assert_eq!(expected.len(), 2 + 35);
    assert_eq!(c.dnr, [expected.clone()]);

    let mut pool = LeasePool::new(&c);
    let plain = handle(&discover([1, 2, 3, 4, 5, 6]), &mut pool, &c).unwrap();
    assert!(dnr_fragments(&plain).is_empty());

    let offer = handle(
        &asking_for_dnr(discover([1, 2, 3, 4, 5, 7]), None),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(dnr_fragments(&offer), [expected]);

    let nak = handle(
        &asking_for_dnr(request([1, 2, 3, 4, 5, 8], [10, 0, 0, 1], None), None),
        &mut pool,
        &c,
    )
    .unwrap();
    assert_eq!(nak.msg_type(), Some(NAK));
    assert!(dnr_fragments(&nak).is_empty());

    c.dnr.clear();
    let offer = handle(
        &asking_for_dnr(discover([1, 2, 3, 4, 5, 9]), None),
        &mut pool,
        &c,
    )
    .unwrap();
    assert!(dnr_fragments(&offer).is_empty());
}

#[test]
/// RFC 9463 makes option 162 concatenation-requiring, so a value over 255 bytes goes out as
/// consecutive fragments.
fn dnr_over_255_bytes_is_split_into_fragments() {
    let mut c = cfg();
    c.dnr = vec![vec![0xa1; 200], vec![0xb2; 150]];
    let mut pool = LeasePool::new(&c);
    let offer = handle(
        &asking_for_dnr(discover([1, 2, 3, 4, 5, 6]), Some(1500)),
        &mut pool,
        &c,
    )
    .unwrap();
    let fragments = dnr_fragments(&offer);
    assert_eq!(fragments.len(), 2);
    assert_eq!(fragments[0].len(), 255);
    assert_eq!(fragments[1].len(), 95);
    assert_eq!(
        fragments.concat(),
        [c.dnr[0].clone(), c.dnr[1].clone()].concat()
    );
    let wire = offer.encode();
    let start = wire.windows(2).position(|pair| pair == [162, 255]).unwrap();
    assert_eq!(&wire[start + 257..start + 259], &[162, 95]);
}

#[test]
/// A client without option 57 takes 576 bytes; instances that do not fit are left out and
/// smaller ones after them still go in.
fn dnr_instances_that_do_not_fit_the_message_size_are_left_out() {
    let mut c = cfg();
    c.dnr = vec![vec![1; 200], vec![2; 100], vec![3; 60]];
    let mut pool = LeasePool::new(&c);
    let offer = |pool: &mut LeasePool, mac: u8, size: Option<u16>| {
        let req = asking_for_dnr(discover([1, 2, 3, 4, 5, mac]), size);
        let offer = handle(&req, pool, &c).unwrap();
        assert!(offer.encode().len() <= reply_capacity(&req));
        dnr_fragments(&offer).concat()
    };

    let small = offer(&mut pool, 1, None);
    assert_eq!(small, [c.dnr[0].clone(), c.dnr[2].clone()].concat());
    // Below the RFC 2131 floor counts as the floor.
    assert_eq!(offer(&mut pool, 2, Some(300)), small);
    assert_eq!(offer(&mut pool, 3, Some(1500)), c.dnr.concat());

    let mut malformed = discover([1, 2, 3, 4, 5, 4]);
    malformed
        .options
        .push((OPT_PARAMETER_REQUEST_LIST, vec![162]));
    malformed.options.push((OPT_MAX_MESSAGE_SIZE, vec![5]));
    let malformed = DhcpMessage::parse(&malformed.encode()).expect("57이 틀려도 요청은 받음");
    assert_eq!(reply_capacity(&malformed), 548);
    assert!(handle(&malformed, &mut LeasePool::new(&c), &c).is_some());
}

#[test]
/// Options 55 and 57 only shape the reply, so neither a long fragmented list nor a size of
/// the wrong length refuses the request, and repeating them does not grow what is kept.
fn parameter_list_and_message_size_never_refuse_a_request() {
    let mut wire = discover([1, 2, 3, 4, 5, 6]).encode();
    wire.pop();
    for _ in 0..3 {
        wire.push(OPT_PARAMETER_REQUEST_LIST);
        wire.push(200);
        wire.extend_from_slice(&[6; 200]);
    }
    wire.extend_from_slice(&[OPT_PARAMETER_REQUEST_LIST, 2, 3, 162]);
    wire.extend_from_slice(&[OPT_MAX_MESSAGE_SIZE, 2, 0x05, 0xdc]);
    for _ in 0..200 {
        wire.extend_from_slice(&[OPT_MAX_MESSAGE_SIZE, 1, 0]);
    }
    wire.push(OPT_END);
    let parsed = DhcpMessage::parse(&wire).expect("55·57 때문에 거부하지 않음");
    assert_eq!(parsed.option(OPT_PARAMETER_REQUEST_LIST), Some(&[162][..]));
    assert_eq!(
        parsed.option(OPT_MAX_MESSAGE_SIZE),
        Some(&[0x05, 0xdc, 0][..])
    );
    assert_eq!(reply_capacity(&parsed), 548);

    let mut without = discover([1, 2, 3, 4, 5, 7]);
    without
        .options
        .push((OPT_PARAMETER_REQUEST_LIST, vec![1, 3, 6]));
    let without = DhcpMessage::parse(&without.encode()).unwrap();
    assert!(without.option(OPT_PARAMETER_REQUEST_LIST).is_none());
}
