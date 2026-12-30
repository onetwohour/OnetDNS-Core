use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::io::Write;

/// Minimal zone with SOA, NS, and glue.
fn write_zone(dir: &Path, name: &str, origin: &str) -> PathBuf {
    let p = dir.join(format!("{name}.zone"));
    let text = format!(
        "$ORIGIN {origin}.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n"
    );
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(text.as_bytes()).unwrap();
    p
}

#[test]
/// The digest is what the file is compared with before this server writes it again.
fn a_signed_mark_holds_only_for_the_text_it_was_made_for() {
    let marked = |text: &str| {
        let (digest, marked) = SourceDigest::of_marked(text);
        assert_eq!(digest, SourceDigest::of(text.as_bytes()));
        marked
    };
    let mut text =
        "$ORIGIN mark.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n"
            .to_string();
    let digest = mark_signed(&mut text);
    assert_eq!(digest, SourceDigest::of(text.as_bytes()));
    assert!(marked(&text));
    parse_zone(&text, "mark.test").unwrap();

    let edited = text.replacen("192.0.2.1", "192.0.2.2", 1);
    assert_ne!(edited, text);
    assert!(
        !marked(&edited),
        "고친 파일을 이 서버가 서명한 그대로로 봤습니다"
    );
    assert!(!marked(text.trim_end()));
    assert!(!marked(&format!("{text}; added\n")));
    let unmarked = text.lines().next().unwrap();
    assert!(!marked(&format!("{unmarked}\n")));
    assert!(!marked(""));
}

#[test]
fn dir_source_loads_all_zones() {
    let scratch = ScratchDir::new();
    let dir = scratch.join("zones");
    let _ = std::fs::create_dir_all(&dir);
    write_zone(&dir, "a", "alpha.test");
    write_zone(&dir, "b", "beta.test");

    let store = DirZoneSource::new(&dir).poll().expect("로드").unwrap();
    assert_eq!(store.len(), 2, "디렉터리의 두 영역 로드");

    let z = store.zone_for(&crate::Name::from_str("ns1.alpha.test").unwrap());
    assert!(z.is_some(), "alpha.test 영역이 ns1.alpha.test를 포함");
    let resp = store.query(
        &crate::Name::from_str("ns1.alpha.test").unwrap(),
        crate::RecordType::A,
    );
    assert!(resp.is_some());
    assert_eq!(
        resp.unwrap().rcode,
        0,
        "ns1.alpha.test A 정상 응답($ORIGIN 존중)"
    );
}

#[test]
/// An editor or a restore can keep the length and the modification time of the file it writes.
fn a_directory_gives_its_zones_again_only_when_a_file_changed() {
    let dir = ScratchDir::new();
    write_zone(&dir, "a", "alpha.test");
    let edited = write_zone(&dir, "b", "beta.test");
    let mut source = DirZoneSource::new(dir.to_path_buf());
    let first = source.poll().unwrap().unwrap();
    assert!(
        source.poll().unwrap().is_none(),
        "바뀐 파일이 없는데 다시 주었습니다"
    );

    let modified = std::fs::metadata(&edited).unwrap().modified().unwrap();
    let text = std::fs::read_to_string(&edited).unwrap();
    std::fs::write(&edited, text.replace("10.0.0.1", "10.0.0.2")).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&edited)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    let second = source
        .poll()
        .unwrap()
        .expect("수정 시각을 되돌린 편집을 놓쳤습니다");
    let zone = |store: &ZoneStore, origin: &str| {
        let origin = crate::Name::from_str(origin).unwrap();
        store.zone_exact(&origin).unwrap().clone()
    };
    assert!(
        zone(&second, "alpha.test").same_build(&zone(&first, "alpha.test")),
        "바뀌지 않은 파일을 다시 파싱했습니다"
    );
    assert!(!zone(&second, "beta.test").same_content(&zone(&first, "beta.test")));

    std::fs::write(&edited, "not a zone\n").unwrap();
    assert!(source.poll().is_err());
    std::fs::remove_file(&edited).unwrap();
    let third = source
        .poll()
        .unwrap()
        .expect("실패한 읽기가 다음 읽기를 막았습니다");
    assert_eq!(third.len(), 1, "지운 파일의 영역이 남았습니다");
}

#[test]
fn dir_source_rejects_unreadable_or_truncated_zone_sets() {
    let scratch = ScratchDir::new();
    let missing = scratch.join("missing-zones");
    assert!(DirZoneSource::new(&missing).poll().is_err());

    let dir = scratch.join("zone-limit");
    let _ = std::fs::create_dir_all(&dir);
    write_zone(&dir, "a", "alpha.test");
    write_zone(&dir, "b", "beta.test");
    write_zone(&dir, "c", "gamma.test");
    let source = DirZoneSource::new(&dir);
    assert!(source.zone_files_with_limit(2).is_err());
}

#[test]
fn limited_reader_rechecks_actual_bytes() {
    let dir = ScratchDir::new();
    let path = dir.join("limited-read");
    std::fs::write(&path, b"12345").unwrap();

    assert_eq!(read_file_limited(&path, 5, "test").unwrap(), b"12345");
    assert!(read_file_limited(&path, 4, "test").is_err());
}
