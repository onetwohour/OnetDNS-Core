use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::unix_now;

#[test]
/// No partial restore.
fn persisted_duplicate_ip_rejects_the_whole_dhcp6_file() {
    let dir = ScratchDir::new();
    let path = dir.join("duplicate-lease6.txt");
    let expiry = unix_now() + 3_600;
    let first = format!("{LEASE_HEADER}010101 00000001 2001:db8::100 {expiry}\n");
    std::fs::write(&path, &first).unwrap();
    assert_eq!(
        load_leases6(path.clone()).0.len(),
        1,
        "첫 줄은 유효한 임대여야 한다"
    );

    std::fs::write(
        &path,
        format!("{first}020202 00000002 2001:db8::100 {expiry}\n"),
    )
    .unwrap();
    assert!(load_leases6(path.clone()).0.is_empty());
}

#[test]
/// A line says what one IA holds now, replacing what earlier lines said. An append cut short leaves
/// a last line without its newline, whose client was not answered.
fn the_lease_file_replays_its_lines_in_order() {
    let dir = ScratchDir::new();
    let path = dir.join("lease6-replay.txt");
    let expiry = unix_now() + 3_600;
    let lease = |client: u8, host: u16| {
        format!("0{client}0{client}0{client} 00000001 2001:db8::{host} {expiry}\n")
    };
    let text = [
        lease(1, 100),
        lease(1, 101),
        lease(2, 100),
        lease(3, 102),
        "030303 00000001\n".into(),
        lease(4, 102),
        "050505 00000001 2001:db8".into(),
    ]
    .concat();
    std::fs::write(&path, format!("{LEASE_HEADER}{text}")).unwrap();
    let mut held: Vec<(u8, u16)> = load_leases6(path.clone())
        .0
        .into_iter()
        .map(|(key, binding)| (key[0], Ipv6Addr::from(binding.ip).segments()[7]))
        .collect();
    held.sort_unstable();
    assert_eq!(held, [(1, 0x101), (2, 0x100), (4, 0x102)]);
}

#[test]
/// Options a later release adds, and tokens no release writes.
fn lease_lines_skip_options_they_do_not_know() {
    let dir = ScratchDir::new();
    let path = dir.join("lease6-options.txt");
    let expiry = unix_now() + 3_600;
    let leases = |options: &str| {
        let line = format!("010101 00000001 2001:db8::100 {expiry}{options}");
        std::fs::write(&path, format!("{LEASE_HEADER}{line}\n")).unwrap();
        load_leases6(path.clone()).0.len()
    };
    assert_eq!(leases(" later=1 prefix=56"), 1);
    assert_eq!(leases(" later"), 0);
}
