use super::*;

#[test]
fn same_content_means_one_build_or_one_text() {
    let text = "$ORIGIN same.test.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n";
    let built = parse_zone(text, "same.test").unwrap();
    let reparsed = parse_zone(text, "same.test").unwrap();
    assert!(built.same_content(&built.clone()));
    assert!(
        !built.same_content(&reparsed),
        "따로 만든 영역을 같은 것으로 봤다"
    );
    let read = |text: &str, origin: &str| source::read_source_zone(text, origin, None).unwrap();
    assert!(read(text, "same.test").same_content(&read(text, "same.test")));
    assert!(!read(text, "same.test").same_content(&read(&format!("{text};\n"), "same.test")));

    let relative = "same.test. 60 IN SOA ns.test. hostmaster.test. 1 60 60 3600 60\nsame.test. 60 IN NS ns.test.\nwww 60 IN A 192.0.2.1\n";
    assert!(
        !read(relative, "same.test").same_content(&read(relative, "sub.same.test")),
        "상대 이름을 다른 이름 아래로 읽은 영역을 같은 것으로 봤다"
    );
}

#[test]
fn same_records_compares_the_counted_types_whatever_their_order_and_case() {
    let zone = |records: &str| {
        parse_zone(
            &format!("@ 60 IN SOA ns host 1 60 60 3600 60\n@ 60 IN NS ns\n{records}"),
            "same.test",
        )
        .unwrap()
    };
    let any = |_: RecordType| true;
    let base = zone("ns 60 IN A 192.0.2.1\nm 60 IN MX 10 Mail\nm 60 IN MX 20 ns\n");
    assert!(base.same_records(
        &zone("M 60 IN MX 20 NS\nm 60 IN MX 10 mail\nns 60 IN A 192.0.2.1\n"),
        any
    ));
    for other in [
        "ns 60 IN A 192.0.2.1\nm 60 IN MX 10 mail\n",
        "ns 60 IN A 192.0.2.1\nm 30 IN MX 10 mail\nm 30 IN MX 20 ns\n",
        "ns 60 IN A 192.0.2.1\nm 60 IN MX 10 mail\nm 60 IN MX 20 ns\nx 60 IN A 192.0.2.1\n",
        "ns 60 IN A 192.0.2.1\n",
    ] {
        assert!(!base.same_records(&zone(other), any), "{other}");
        assert!(!zone(other).same_records(&base, any), "{other}");
    }
    assert!(
        base.same_records(&zone("ns 60 IN A 192.0.2.1\n"), |rtype| rtype
            != RecordType::MX),
        "세지 않는 유형까지 비교했습니다"
    );
}
