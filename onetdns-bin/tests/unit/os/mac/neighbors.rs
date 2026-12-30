use std::collections::HashMap;
use std::net::IpAddr;

use super::*;

const A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0, 0, 1];
const B: [u8; 6] = [0xaa, 0xbb, 0xcc, 0, 0, 2];
const REACHABLE: u16 = 0x02;
const FAILED: u16 = 0x20;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// The addresses that name a device.
fn texts(neighbors: Neighbors) -> Vec<String> {
    let mut texts: Vec<_> = neighbors
        .into_iter()
        .filter_map(|(ip, mac)| Some(format!("{ip} {}", mac?)))
        .collect();
    texts.sort();
    texts
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_stop_ends_the_wait_for_changes() {
    let stop = std::sync::Arc::<onetdns_core::signal::Signal>::default();
    let waiter = std::thread::spawn({
        let (changes, stop) = (Changes::subscribe().unwrap(), stop.clone());
        // This machine's own neighbors may change meanwhile.
        move || while !changes.wait(&Neighbors::new(), &stop).unwrap() {}
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    stop.raise();
    let ended = || waiter.is_finished();
    crate::testing::wait_until("멈춤이 대기를 끝내지 않았습니다", ended);
    waiter.join().unwrap();
}

#[test]
fn only_unicast_six_byte_addresses_name_a_device() {
    let mut table = Table::default();
    table.add(ip("192.0.2.1"), &A);
    table.add(ip("192.0.2.2"), &[0xff; 6]);
    table.add(ip("ff02::1"), &[0x33, 0x33, 0, 0, 0, 1]);
    table.add(ip("192.0.2.3"), &[0; 6]);
    table.add(ip("192.0.2.4"), &[0x80; 20]);
    assert_eq!(texts(table.0), ["192.0.2.1 aa:bb:cc:00:00:01"]);
}

#[test]
fn an_address_two_links_disagree_on_names_no_device() {
    let mut table = Table::default();
    table.add(ip("fe80::1"), &A);
    table.add(ip("fe80::1"), &B);
    table.add(ip("fe80::1"), &A);
    table.add(ip("fe80::2"), &A);
    table.add(ip("fe80::2"), &A);
    assert_eq!(
        texts(table.0),
        ["fe80::2 aa:bb:cc:00:00:01"],
        "두 링크가 다른 MAC 주소를 주는 주소로는 기기를 식별하지 않아야 합니다"
    );
}

/// A netlink message: header, then body, padded to four bytes.
fn message(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&[0; 10]);
    out.extend_from_slice(body);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// An ndmsg with NDA_DST and NDA_LLADDR.
fn ndmsg(family: u8, state: u16, destination: &[u8], hardware: &[u8]) -> Vec<u8> {
    let mut body = vec![family, 0, 0, 0, 2, 0, 0, 0];
    body.extend_from_slice(&state.to_ne_bytes());
    body.extend_from_slice(&[0, 1]);
    body.extend(attribute(1, destination));
    body.extend(attribute(2, hardware));
    body
}

fn neighbor(family: u8, state: u16, destination: &[u8], hardware: &[u8]) -> Vec<u8> {
    message(RTM_NEWNEIGH, &ndmsg(family, state, destination, hardware))
}

fn status(kind: u16, errno: i32) -> Vec<u8> {
    message(kind, &errno.to_ne_bytes())
}

#[test]
fn a_netlink_dump_gives_the_usable_neighbors_of_both_families() {
    let v6: IpAddr = ip("2001:db8::1");
    let IpAddr::V6(v6) = v6 else { unreachable!() };
    let mut first = neighbor(2, 0x02, &[192, 0, 2, 1], &A);
    first.extend(neighbor(10, 0x04, &v6.octets(), &B));
    first.extend(neighbor(2, 0x20, &[192, 0, 2, 3], &A));
    first.extend(neighbor(2, 0x40, &[192, 0, 2, 4], &A));
    first.extend(message(24, &[0; 12]));
    let mut table = Table::default();
    assert!(
        !netlink::parse(&first, &mut table).unwrap(),
        "DONE 이 오기 전에는 덤프를 끝내지 않아야 합니다"
    );

    let mut last = neighbor(2, 0x80, &[192, 0, 2, 5], &B);
    last.extend(status(3, 0));
    assert!(
        netlink::parse(&last, &mut table).unwrap(),
        "DONE 에서 덤프를 끝내야 합니다"
    );
    assert_eq!(
        texts(table.0),
        [
            "192.0.2.1 aa:bb:cc:00:00:01",
            "192.0.2.5 aa:bb:cc:00:00:02",
            "2001:db8::1 aa:bb:cc:00:00:02",
        ],
        "FAILED 나 NOARP 상태의 이웃은 빼야 합니다"
    );
}

#[test]
fn only_a_report_that_may_change_the_reading_counts() {
    let known: Neighbors = HashMap::from([
        (ip("192.0.2.1"), Some(MacText::new(A))),
        (ip("192.0.2.9"), None),
    ]);
    let changes = |report: &[u8]| netlink::changes(report, &known);
    let deleted = |destination: &[u8]| message(RTM_DELNEIGH, &ndmsg(2, REACHABLE, destination, &A));
    assert!(
        !changes(&neighbor(2, REACHABLE, &[192, 0, 2, 1], &A)),
        "MAC 주소가 그대로인 상태 변화는 세지 않아야 합니다"
    );
    assert!(changes(&neighbor(2, REACHABLE, &[192, 0, 2, 1], &B)));
    assert!(
        changes(&neighbor(2, FAILED, &[192, 0, 2, 1], &A)),
        "커널이 더는 보내지 않는 이웃은 세야 합니다"
    );
    assert!(changes(&deleted(&[192, 0, 2, 1])));
    assert!(changes(&neighbor(2, REACHABLE, &[192, 0, 2, 2], &A)));
    assert!(
        !changes(&neighbor(2, FAILED, &[192, 0, 2, 2], &A)),
        "모르는 주소의 실패는 세지 않아야 합니다"
    );
    assert!(!changes(&neighbor(
        2,
        REACHABLE,
        &[192, 0, 2, 2],
        &[0xff; 6]
    )));
    assert!(
        changes(&deleted(&[192, 0, 2, 9])),
        "두 링크가 어긋나던 주소에서 한 링크가 빠지면 세야 합니다"
    );
    assert!(
        !changes(&neighbor(7, REACHABLE, &[], &A)),
        "브리지의 전달 항목은 세지 않아야 합니다"
    );
    let whole = neighbor(2, REACHABLE, &[192, 0, 2, 2], &A);
    assert!(
        changes(&whole[..whole.len() - 4]),
        "잘린 알림은 세야 합니다"
    );
}

/// Sets `2001:db8::1` on `lo` to `hardware` in `state`, or deletes it, as `ip neigh` does.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn on_lo(kind: u16, state: u16, hardware: &[u8]) {
    let IpAddr::V6(address) = ip("2001:db8::1") else {
        unreachable!()
    };
    // lo is the first link of every network namespace.
    let mut body = vec![10, 0, 0, 0, 1, 0, 0, 0];
    body.extend_from_slice(&state.to_ne_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend(attribute(1, &address.octets()));
    if !hardware.is_empty() {
        body.extend(attribute(2, hardware));
    }
    let mut request = message(kind, &body);
    // NLM_F_REQUEST, NLM_F_ACK, NLM_F_REPLACE and NLM_F_CREATE.
    request[6..8].copy_from_slice(&0x0505u16.to_ne_bytes());
    let socket = system::open().unwrap();
    system::send(&socket, &request).unwrap();
    let mut answer = [0u8; 1024];
    let (len, _) = system::receive(&socket, &mut answer, 0).unwrap();
    // An NLMSG_ERROR: the header, then the errno, zero on success.
    assert!(len >= 20);
    let errno = i32::from_ne_bytes([answer[16], answer[17], answer[18], answer[19]]);
    assert_eq!(errno, 0, "커널이 이웃 항목 요청을 받아들여야 합니다");
}

/// Needs CAP_NET_ADMIN, e.g. in `unshare -rn` with `lo` up.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
#[ignore]
fn the_kernel_reports_what_changes_the_reading() {
    const PERMANENT: u16 = 0x80;
    // Raised from the start, so each wait reads what is queued and returns.
    let stop = onetdns_core::signal::Signal::default();
    stop.raise();
    let changes = Changes::subscribe().unwrap();
    let known = read().unwrap();
    on_lo(RTM_NEWNEIGH, PERMANENT, &A);
    assert!(
        !changes.wait(&known, &stop).unwrap(),
        "새 이웃을 알려야 합니다"
    );
    let known = read().unwrap();
    assert_eq!(known.get(&ip("2001:db8::1")), Some(&Some(MacText::new(A))));

    on_lo(RTM_NEWNEIGH, REACHABLE, &A);
    assert!(
        changes.wait(&known, &stop).unwrap(),
        "읽은 표를 바꾸지 않는 알림은 세지 않아야 합니다"
    );
    on_lo(RTM_DELNEIGH, 0, &[]);
    assert!(
        !changes.wait(&known, &stop).unwrap(),
        "지운 이웃을 알려야 합니다"
    );
}

#[test]
fn a_netlink_error_or_a_cut_message_fails_the_read() {
    let mut table = Table::default();
    let refused = netlink::parse(&status(2, -1), &mut table).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(1));
    let interrupted = netlink::parse(&status(3, -4), &mut table).unwrap_err();
    assert_eq!(interrupted.raw_os_error(), Some(4));
    let whole = neighbor(2, 0x02, &[192, 0, 2, 1], &A);
    let cut = netlink::parse(&whole[..whole.len() - 4], &mut table).unwrap_err();
    assert_eq!(cut.kind(), std::io::ErrorKind::InvalidData);
}

/// A routing message: rt_msghdr, then the addresses `present` names, each padded to four bytes.
fn route(present: u32, sockaddrs: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; 92];
    out[12..16].copy_from_slice(&present.to_ne_bytes());
    for sockaddr in sockaddrs {
        out.extend_from_slice(sockaddr);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    let len = out.len() as u16;
    out[..2].copy_from_slice(&len.to_ne_bytes());
    out
}

fn sockaddr_in(octets: [u8; 4]) -> Vec<u8> {
    let mut out = vec![16, 2, 0, 0];
    out.extend_from_slice(&octets);
    out.resize(16, 0);
    out
}

fn sockaddr_in6(octets: [u8; 16]) -> Vec<u8> {
    let mut out = vec![28, 30, 0, 0, 0, 0, 0, 0];
    out.extend_from_slice(&octets);
    out.resize(28, 0);
    out
}

fn sockaddr_dl(hardware: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 18, 4, 0, 6, 3, hardware.len() as u8, 0];
    out.extend_from_slice(b"en0");
    out.extend_from_slice(hardware);
    out.resize(out.len().max(20), 0);
    out[0] = out.len() as u8;
    out
}

#[test]
fn routing_messages_give_neighbors_without_the_embedded_link_scope() {
    let IpAddr::V6(scoped) = ip("fe80:4::1") else {
        unreachable!()
    };
    let mut dump = route(0b11, &[&sockaddr_in([192, 0, 2, 1]), &sockaddr_dl(&A)]);
    dump.extend(route(
        0b11,
        &[&sockaddr_in6(scoped.octets()), &sockaddr_dl(&B)],
    ));
    dump.extend(route(
        0b11,
        &[&sockaddr_in([192, 0, 2, 3]), &sockaddr_dl(&[])],
    ));
    dump.extend(route(
        0b111,
        &[&sockaddr_in([192, 0, 2, 4]), &sockaddr_dl(&B), &[0; 8]],
    ));
    let mut table = Table::default();
    routes::parse(&dump, &mut table);
    assert_eq!(
        texts(table.0),
        [
            "192.0.2.1 aa:bb:cc:00:00:01",
            "192.0.2.4 aa:bb:cc:00:00:02",
            "fe80::1 aa:bb:cc:00:00:02",
        ],
        "링크 로컬 주소에 섞인 인터페이스 번호는 지우고, 하드웨어 주소가 없는 항목은 빼야 합니다"
    );
}

#[test]
fn a_routing_message_shorter_than_its_header_ends_the_dump() {
    let mut dump = route(0b11, &[&sockaddr_in([192, 0, 2, 1]), &sockaddr_dl(&A)]);
    let mut short = route(0b11, &[&sockaddr_in([192, 0, 2, 2]), &sockaddr_dl(&B)]);
    short[..2].copy_from_slice(&40u16.to_ne_bytes());
    dump.extend(short);
    let mut table = Table::default();
    routes::parse(&dump, &mut table);
    assert_eq!(texts(table.0), ["192.0.2.1 aa:bb:cc:00:00:01"]);
}
