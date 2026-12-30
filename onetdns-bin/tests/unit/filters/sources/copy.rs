use super::*;
use onetdns_core::test_scratch::ScratchDir;

const URL_LINE: &str = "# onetdns-url:https://lists.example/ads.txt";

#[test]
fn a_header_value_that_could_split_a_line_is_dropped() {
    assert_eq!(header_value("\"ok\""), Some("\"ok\"".to_string()));
    assert_eq!(header_value("a\r\nX-Injected: 1"), None);
    assert_eq!(header_value(""), None);
}

#[test]
fn a_copy_gives_back_its_header_and_the_list_as_it_came() {
    let dir = ScratchDir::new();
    let path = dir.join("ads.list");
    let header = Header {
        updated_unix: 7,
        validators: Validators {
            etag: Some("W/\"1f\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_string()),
        },
    };
    let list = "! Title: 예시\r\n||ads.example^";
    let whole = (header.text(URL_LINE).len() + list.len()) as u64;
    write(&path, URL_LINE, &header, list.as_bytes(), whole).unwrap();
    assert!(
        write(
            &path,
            URL_LINE,
            &header,
            "||b^".as_bytes(),
            whole - list.len() as u64
        )
        .is_err(),
        "정한 크기보다 긴 사본을 저장했습니다"
    );

    let (read, mut reader) = open(&path, URL_LINE).unwrap();
    assert_eq!(read, header);
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, list);

    let other = "# onetdns-url:https://lists.example/other.txt";
    assert!(open(&path, other).is_err(), "다른 목록의 사본을 읽었습니다");
    std::fs::write(&path, format!("{URL_LINE}\n||ads.example^\n")).unwrap();
    assert!(
        open(&path, URL_LINE).is_err(),
        "받은 시각이 없는 사본을 읽었습니다"
    );
}

#[test]
fn a_header_ends_at_the_first_other_line_however_long_the_lines_are() {
    let dir = ScratchDir::new();
    let path = dir.join("long.list");
    let long = "a".repeat(20_000);
    let header = Header {
        updated_unix: 7,
        validators: Validators {
            etag: Some(long.clone()),
            last_modified: None,
        },
    };
    for list in [format!("||{long}^\n"), "# onetdns\n".into(), "#".into()] {
        write(&path, URL_LINE, &header, list.as_bytes(), 1 << 20).unwrap();
        let (read, reader) = open(&path, URL_LINE).unwrap();
        assert!(read == header, "머리를 잃었습니다");
        let rest = io::read_to_string(reader).unwrap();
        assert!(rest == list, "목록의 첫 줄을 잃었습니다");
    }
}

#[test]
fn a_list_is_read_for_its_title_and_rules() {
    let list = "\
! comment
# Title: 예시 차단 목록
||ads.example^

! Title: 다른 제목
||track.example^
";
    let summary = summarize(Kind::Blocklist, list.as_bytes()).unwrap();
    assert_eq!(summary.title, "예시 차단 목록");
    assert_eq!(summary.rules, 2);

    let zone = "$TTL 60\n@ SOA ns. host. 1 1 1 1 1\n; note A\nbad.example cname .\n";
    let summary = summarize(Kind::Rpz, zone.as_bytes()).unwrap();
    assert_eq!(summary.rules, 1);
}

#[test]
/// Saving one of these would leave a copy that every later build fails on.
fn what_a_build_could_not_use_is_refused() {
    for (list, reason) in [
        (
            b"<!DOCTYPE html><html><body>Sign in</body>".as_slice(),
            "not a filter list",
        ),
        (
            b"\n  <HTML>\n||ads.example^\n".as_slice(),
            "not a filter list",
        ),
        (b"||ads.example^\n\0\n".as_slice(), "not a filter list"),
        (b"! only a comment\n\n".as_slice(), "no rules"),
        (b"".as_slice(), "no rules"),
        (b"||ads.example^\n\xff\xfe\n".as_slice(), "UTF-8"),
    ] {
        let error = summarize(Kind::Blocklist, list).unwrap_err();
        assert!(error.contains(reason), "{reason}: {error}");
    }
}
