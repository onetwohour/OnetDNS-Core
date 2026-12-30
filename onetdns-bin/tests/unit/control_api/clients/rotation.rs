use std::net::Ipv4Addr;
use std::sync::Arc;

use onetdns_edge::dhcp::{ClientIdentity, DhcpConfig};

use super::*;

const PHONE: [u8; 6] = [0xda, 0xa1, 0x19, 0, 0, 1];
const PHONE_NOW: [u8; 6] = [0x06, 0xa1, 0x19, 0, 0, 2];

fn pool() -> LeasePool {
    LeasePool::new(&DhcpConfig {
        server_ip: Ipv4Addr::new(192, 168, 1, 1),
        range_start: Ipv4Addr::new(192, 168, 1, 100),
        range_end: Ipv4Addr::new(192, 168, 1, 200),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        router: Ipv4Addr::new(192, 168, 1, 1),
        dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
        lease_secs: 3600,
        tftp_server: None,
        boot_file: None,
        domain_name: None,
        dnr: Vec::new(),
        lease_file: None,
        static_file: None,
    })
}

fn address(last: u8) -> u32 {
    u32::from(Ipv4Addr::new(192, 168, 1, last))
}

fn lease(pool: &mut LeasePool, mac: [u8; 6], last: u8, name: &str) {
    let identity = ClientIdentity::Hardware(mac);
    assert!(pool.commit(&identity, mac, address(last), Some(name.to_string())));
}

/// `PHONE` leaves the network as "phone", which the returning device asks for under `now`.
fn rotated(now: [u8; 6], name: &str) -> LeasePool {
    let mut pool = pool();
    lease(&mut pool, PHONE, 101, "phone");
    pool.release(&ClientIdentity::Hardware(PHONE), address(101));
    lease(&mut pool, now, 102, name);
    pool
}

fn client(name: &str, mac: &[&str]) -> ClientConfig {
    ClientConfig {
        name: name.to_string(),
        mac: mac.iter().map(|mac| (*mac).to_string()).collect(),
        ..ClientConfig::default()
    }
}

fn found(clients: &[ClientConfig], pool: &LeasePool) -> Vec<Vec<([u8; 6], [u8; 6], String)>> {
    rotations(clients, pool, &VendorDb::builtin())
        .into_iter()
        .map(|entry| {
            entry
                .into_iter()
                .map(|rotation| (rotation.from, rotation.to, rotation.hostname))
                .collect()
        })
        .collect()
}

#[test]
fn a_device_back_under_a_new_random_address_is_proposed_for_its_entry() {
    let pool = rotated(PHONE_NOW, "Phone");
    let clients = [
        client("tv", &["b8:27:eb:00:00:09"]),
        client("phone", &["DA-A1-19-00-00-01"]),
    ];
    assert_eq!(
        found(&clients, &pool),
        [vec![], vec![(PHONE, PHONE_NOW, "Phone".to_string())]],
        "이름은 대소문자와 상관없이 같아야 합니다"
    );
    let left_at = rotations(&clients, &pool, &VendorDb::builtin())[1][0].left_at;
    assert!(left_at.abs_diff(onetdns_core::unix_now()) <= 2, "{left_at}");
}

#[test]
fn a_name_alone_proposes_nothing_without_a_random_unlisted_address_holding_it() {
    let phone = [client("phone", &["da:a1:19:00:00:01"])];
    let none = vec![Vec::new()];
    assert_eq!(
        found(&phone, &rotated(PHONE_NOW, "laptop")),
        none,
        "다른 이름"
    );
    assert_eq!(
        found(&phone, &rotated([0xb8, 0x27, 0xeb, 0, 0, 2], "phone")),
        none,
        "제조사가 준 주소"
    );
    assert_eq!(
        found(&phone, &rotated([0x52, 0x54, 0x00, 0, 0, 2], "phone")),
        none,
        "가상 머신이 늘 쓰는 QEMU 주소"
    );
    let both = [
        client("phone", &["da:a1:19:00:00:01"]),
        client("tablet", &["06:a1:19:00:00:02"]),
    ];
    assert_eq!(
        found(&both, &rotated(PHONE_NOW, "phone")),
        [vec![], vec![]],
        "다른 항목에 이미 적힌 주소"
    );

    let mut pool = pool();
    let vendor = [0x00, 0x1a, 0x2b, 0, 0, 1];
    lease(&mut pool, vendor, 101, "phone");
    pool.release(&ClientIdentity::Hardware(vendor), address(101));
    lease(&mut pool, PHONE_NOW, 102, "phone");
    assert_eq!(
        found(&[client("phone", &["00:1a:2b:00:00:01"])], &pool),
        none,
        "바뀌지 않는 주소는 떠났어도 후보를 찾지 않습니다"
    );
}

#[test]
/// A device can lease under two client identities, and giving up one does not make it leave.
fn an_address_another_identity_still_leases_has_not_left() {
    let mut pool = pool();
    lease(&mut pool, PHONE, 101, "phone");
    let other = ClientIdentity::Opaque(Arc::from(&b"\x01phone"[..]));
    assert!(pool.commit(&other, PHONE, address(103), None));
    pool.release(&ClientIdentity::Hardware(PHONE), address(101));
    lease(&mut pool, PHONE_NOW, 102, "phone");
    assert!(pool.departed(PHONE).is_some());
    assert_eq!(
        found(&[client("phone", &["da:a1:19:00:00:01"])], &pool),
        vec![Vec::new()]
    );
}

#[test]
/// A static assignment can give a second lease the same name, and then the name points at no one
/// device, whether that lease comes before or after the device's own.
fn a_name_two_leases_hold_proposes_nothing() {
    let random_after = ([0x06, 0xa1, 0x19, 0, 0, 3], 150);
    let vendor_before = ([0x00, 0x11, 0x22, 0, 0, 4], 100);
    for (twin, last) in [random_after, vendor_before] {
        let mut pool = rotated(PHONE_NOW, "phone");
        let identity = ClientIdentity::Hardware(twin);
        pool.add_reservation(identity.clone(), address(last), Some("phone".into()))
            .unwrap()
            .write()
            .unwrap();
        assert!(pool.commit(&identity, twin, address(last), None));
        assert_eq!(
            found(&[client("phone", &["da:a1:19:00:00:01"])], &pool),
            vec![Vec::new()],
            "이름이 같은 두 기기 가운데 하나를 골랐습니다: {twin:02x?}"
        );
    }
}
