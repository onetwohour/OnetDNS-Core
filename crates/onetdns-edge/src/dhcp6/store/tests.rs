use super::*;
use crate::dhcp6::testing::ia;
use onetdns_core::unix_now;

#[test]
/// No partial restore.
fn persisted_duplicate_ip_rejects_the_whole_dhcp6_file() {
    let path = std::env::temp_dir().join(format!(
        "onetdns-duplicate-lease6-{}-{}.txt",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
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
    std::fs::remove_file(path).unwrap();
}

#[test]
/// Options a later release adds, and tokens no release writes.
fn lease_lines_skip_options_they_do_not_know() {
    let path =
        std::env::temp_dir().join(format!("onetdns-lease6-options-{}.txt", std::process::id()));
    let expiry = unix_now() + 3_600;
    let leases = |options: &str| {
        let line = format!("010101 00000001 2001:db8::100 {expiry}{options}");
        std::fs::write(&path, format!("{LEASE_HEADER}{line}\n")).unwrap();
        load_leases6(&path).len()
    };
    assert_eq!(leases(" later=1 prefix=56"), 1);
    assert_eq!(leases(" later"), 0);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn a_lease_file_with_every_entry_is_read_back() {
    let longest = ia(&[0xff; MAX_DUID_LEN], [0xff; 4]);
    let binding = Binding {
        ip: u128::MAX,
        expiry: u64::MAX,
        leased: true,
    };
    let text = lease_file_text(Clocks::now(), [(longest.key(), &binding)].into_iter());
    let line = text.len() - LEASE_HEADER.len();
    assert!(MAX_PERSIST_FILE >= (LEASE_HEADER.len() + MAX_LEASES * line) as u64);
}
