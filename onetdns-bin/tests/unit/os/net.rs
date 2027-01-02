use super::*;
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn backup_names_do_not_collide_after_sanitizing_adapter_names() {
    let dir = Path::new("backup");
    assert_ne!(
        backup_file(dir, "Ethernet-2"),
        backup_file(dir, "Ethernet_2")
    );
    let path = backup_file(Path::new(""), "0/9:@AZ[`az{");
    let name = path.to_str().unwrap();
    assert!(name.starts_with("dns-backup-0_9__AZ__az_-"), "{name}");
}

#[test]
fn backup_payload_is_bound_to_the_original_adapter() {
    let dir = ScratchDir::new();
    let path = backup_file(&dir, "Ethernet-2");
    onetdns_core::fs::atomic_write(&path, &backup_blob("Ethernet-2", b"1.1.1.1")).unwrap();

    assert_eq!(read_backup(&path, "Ethernet-2").unwrap(), "1.1.1.1");
    assert!(read_backup(&path, "Ethernet_2").is_err());

    let id = backup_adapter_id("Ethernet-2");
    let later = format!("ONETDNS-DNS-BACKUP\n{id} later=1\n1.1.1.1");
    onetdns_core::fs::atomic_write(&path, later.as_bytes()).unwrap();
    assert_eq!(read_backup(&path, "Ethernet-2").unwrap(), "1.1.1.1");
    let broken = format!("ONETDNS-DNS-BACKUP\n{id} later\n1.1.1.1");
    onetdns_core::fs::atomic_write(&path, broken.as_bytes()).unwrap();
    assert!(read_backup(&path, "Ethernet-2").is_err());
}
