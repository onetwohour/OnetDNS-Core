use super::*;

fn read(text: &str) -> (VendorDb, usize) {
    let mut db = VendorDb::builtin();
    let n = db.read(text);
    (db, n)
}

fn mac(text: &str) -> [u8; 6] {
    onetdns_core::mac::parse_mac(text).unwrap()
}

#[test]
fn builtin_vendors_are_known_without_a_file() {
    let db = VendorDb::builtin();
    assert_eq!(db.lookup(mac("b8:27:eb:12:34:56")), Some("Raspberry Pi"));
    assert_eq!(db.lookup(mac("00:0c:29:00:00:01")), Some("VMware"));
    assert_eq!(db.lookup(mac("de:ad:be:ef:00:00")), None);
}

#[test]
/// QEMU gives its virtual machines locally administered addresses from a block of its own, which
/// they keep.
fn a_random_address_is_locally_administered_and_in_no_named_block() {
    let db = VendorDb::builtin();
    assert!(db.is_random(mac("da:a1:19:12:34:56")));
    assert!(!db.is_random(mac("52:54:00:12:34:56")), "QEMU");
    assert!(!db.is_random(mac("b8:27:eb:12:34:56")), "Raspberry Pi");
}

#[test]
fn a_line_names_a_block_by_its_prefix() {
    let (db, n) = read(
        "# comment\n\
         00:11:22  Acme Corp\n\
         AA-BB-CC\tFoo Inc\n\
         00:00:0c\tCisco\tCisco Systems, Inc\n\
         b827eb RaspberryPi\n\
         0011 Short\n\
         001123\n\
         MA-L,286FB9,Nokia Shanghai Bell Co. Ltd.,CN\n",
    );
    assert_eq!(n, 4, "접두사와 이름이 모두 있는 줄만 읽어야 합니다");
    assert_eq!(db.lookup(mac("00:11:22:00:00:01")), Some("Acme Corp"));
    assert_eq!(db.lookup(mac("aa:bb:cc:00:00:01")), Some("Foo Inc"));
    assert_eq!(
        db.lookup(mac("00:00:0c:00:00:01")),
        Some("Cisco Systems, Inc"),
        "manuf 는 짧은 이름 뒤의 전체 이름을 써야 합니다"
    );
    assert_eq!(db.lookup(mac("b8:27:eb:00:00:01")), Some("RaspberryPi"));
    assert_eq!(
        db.lookup(mac("a2:86:fb:00:00:01")),
        None,
        "CSV 줄의 글자에서 16진수만 골라 블록을 만들면 안 됩니다"
    );
}

#[test]
fn a_narrower_block_names_its_own_vendor() {
    let (db, n) = read(
        "00:1B:C5\tIeeeRegi\tIEEE Registration Authority\n\
         00:1B:C5:00:00:00/36\tConverg\tConverging Systems Inc.\n\
         00:1B:C5:00:10:00/36\tOther\tOther Inc.\n\
         00:55:DA:00:00:00/28\tShinkoTe\tShinko Technos co.,ltd.\n",
    );
    assert_eq!(n, 4);
    assert_eq!(
        db.lookup(mac("00:1b:c5:00:00:01")),
        Some("Converging Systems Inc.")
    );
    assert_eq!(db.lookup(mac("00:1b:c5:00:1f:ff")), Some("Other Inc."));
    assert_eq!(
        db.lookup(mac("00:1b:c5:ff:00:00")),
        Some("IEEE Registration Authority"),
        "좁은 블록에 없는 주소는 넓은 블록의 제조사로 찾아야 합니다"
    );
    assert_eq!(
        db.lookup(mac("00:55:da:0f:ff:ff")),
        Some("Shinko Technos co.,ltd.")
    );
    assert_eq!(db.lookup(mac("00:55:da:10:00:00")), None);
}

/// The layout of IEEE's `oui.txt`, `mam.txt` and `oui36.txt`.
const IEEE: &str = "OUI/MA-L\t\t\tOrganization\r\n\
company_id\t\t\tOrganization\r\n\
\t\t\t\tAddress\r\n\
\r\n\
28-6F-B9   (hex)\t\tNokia Shanghai Bell Co., Ltd.\r\n\
286FB9     (base 16)\t\tNokia Shanghai Bell Co., Ltd.\r\n\
\t\t\t\tNo.388 Ning Qiao Road\r\n\
\t\t\t\t100085 Beijing\r\n\
\t\t\t\tCN\r\n\
\r\n\
FC-A4-7A   (hex)\t\tHefei Feier\r\n\
C00000-CFFFFF     (base 16)\t\tHefei Feier\r\n\
\t\t\t\t101-0051 Tokyo\r\n\
\r\n\
70-B3-D5   (hex)\t\tSeiwa Giken\r\n\
F2F000-F2FFFF     (base 16)\t\tSeiwa Giken\r\n";

#[test]
fn ieee_registry_text_gives_whole_and_partial_blocks() {
    let (db, n) = read(IEEE);
    assert_eq!(n, 3, "주소 줄은 블록이 아니어야 합니다");
    assert_eq!(
        db.lookup(mac("28:6f:b9:12:34:56")),
        Some("Nokia Shanghai Bell Co., Ltd.")
    );
    assert_eq!(db.lookup(mac("fc:a4:7a:c1:23:45")), Some("Hefei Feier"));
    assert_eq!(
        db.lookup(mac("fc:a4:7a:d0:00:00")),
        None,
        "MA-M 블록의 제조사가 OUI 전체를 가지면 안 됩니다"
    );
    assert_eq!(db.lookup(mac("70:b3:d5:f2:f1:23")), Some("Seiwa Giken"));
    assert_eq!(db.lookup(mac("70:b3:d5:f3:00:00")), None);
}

#[test]
fn an_ieee_parent_without_a_range_is_the_vendors_whole() {
    let (db, n) = read(
        "FC-A4-7A   (hex)\t\tFirst\n\
         70-B3-D5   (hex)\t\tSecond\n\
         C00010-CFFFFF     (base 16)\t\tSecond\n",
    );
    assert_eq!(n, 1, "블록 경계에 맞지 않는 범위는 블록이 아니어야 합니다");
    assert_eq!(db.lookup(mac("fc:a4:7a:00:00:01")), Some("First"));
    assert_eq!(db.lookup(mac("70:b3:d5:c0:00:10")), None);
}
