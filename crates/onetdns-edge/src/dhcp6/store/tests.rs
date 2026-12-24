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
    assert_eq!(load_leases6(&path).len(), 1, "첫 줄은 유효한 임대여야 한다");

    std::fs::write(
        &path,
        format!("{first}020202 00000002 2001:db8::100 {expiry}\n"),
    )
    .unwrap();
    assert!(load_leases6(&path).is_empty());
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
        load_leases6(&path).len()
    };
    assert_eq!(leases(" later=1 prefix=56"), 1);
    assert_eq!(leases(" later"), 0);
}
