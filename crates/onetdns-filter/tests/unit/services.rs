use super::*;

fn parse_ids(revision: u64, ids: &[&str]) -> Result<Catalog, String> {
    let services: Vec<String> = ids
        .iter()
        .map(|id| {
            format!("{{\"id\":\"{id}\",\"name\":\"{id}\",\"group\":\"other\",\"domains\":[\"{id}.example\"]}}")
        })
        .collect();
    Catalog::parse(&format!(
        "{{\"revision\":{revision},\"services\":[{}]}}",
        services.join(",")
    ))
}

fn catalog(revision: u64, ids: &[&str]) -> Catalog {
    parse_ids(revision, ids).expect("테스트 카탈로그")
}

#[test]
fn builtin_catalog_is_valid() {
    let catalog = builtin();
    assert!(catalog.services.len() > 50);
    let youtube = catalog.get("YouTube").expect("대소문자를 가리지 않습니다");
    assert!(youtube.rules().any(|rule| rule == "||googlevideo.com^"));
}

#[test]
fn catalogs_only_hold_blockable_domains() {
    let entry = |domains: &str| {
        Catalog::parse(&format!(
            "{{\"revision\":1,\"services\":[{{\"id\":\"x\",\"name\":\"X\",\"group\":\"other\",\"domains\":[{domains}]}}]}}"
        ))
    };
    assert!(entry("\"cdn.example.com\"").is_ok());
    for bad in [
        "\"com\"",
        "\"Example.com\"",
        "\"*.example.com\"",
        "\"-a.example\"",
        "\"a..example\"",
        "\"example.com^\"",
        "7",
        "",
    ] {
        assert!(entry(bad).is_err(), "{bad}");
    }
    let unknown_field = "{\"revision\":2,\"later\":true,\"services\":[{\"id\":\"x\",\"name\":\"X\",\"group\":\"other\",\"domains\":[\"x.example\"],\"later\":1}]}";
    assert!(
        Catalog::parse(unknown_field).is_ok(),
        "모르는 필드는 무시합니다"
    );
    for bad in [
        "{\"services\":[]}",
        "{\"revision\":0,\"services\":[]}",
        "{\"revision\":1,\"services\":[]}",
        "{\"revision\":1,\"services\":[{\"id\":\"Bad Id\",\"name\":\"X\",\"group\":\"other\",\"domains\":[\"x.example\"]}]}",
    ] {
        assert!(Catalog::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_service_is_written_in_lowercase() {
    let taken = |service: &dyn Fn(&str) -> [String; 3]| -> String {
        let parses = |c: &char| {
            let [id, group, domain] = service(&c.to_string());
            Catalog::parse(&format!(
                "{{\"revision\":1,\"services\":[{{\"id\":\"{id}\",\"name\":\"X\",\"group\":\"{group}\",\"domains\":[\"{domain}\"]}}]}}"
            ))
            .is_ok()
        };
        (0..=127).map(char::from).filter(parses).collect()
    };
    let service = |id: &str, group: &str, label: &str| {
        [id.into(), group.into(), format!("a{label}b.example")]
    };
    let [lowercase, digits] = ["abcdefghijklmnopqrstuvwxyz", "0123456789"];
    assert_eq!(
        taken(&|c| service(c, "other", "")),
        format!("{digits}_{lowercase}")
    );
    assert_eq!(taken(&|c| service("x", c, "")), format!("_{lowercase}"));
    assert_eq!(
        taken(&|c| service("x", "other", c)),
        format!("-.{digits}{lowercase}")
    );
}

#[test]
fn only_a_newer_revision_that_keeps_every_service_replaces() {
    let current = catalog(3, &["a", "b"]);
    assert_eq!(catalog(4, &["a", "b", "c"]).replaces(&current), Ok(true));
    assert_eq!(catalog(3, &["a", "b", "c"]).replaces(&current), Ok(false));
    assert_eq!(catalog(2, &["a", "b", "c"]).replaces(&current), Ok(false));
    assert!(catalog(4, &["a"]).replaces(&current).is_err());
}

#[test]
fn services_are_found_by_id_in_any_case() {
    let catalog = catalog(1, &["video", "a", "c2"]);
    for id in ["video", "VIDEO", "a", "A", "c2", "C2"] {
        assert!(catalog.get(id).is_some(), "{id} 를 찾아야 합니다");
    }
    for id in ["", "b", "c", "video2"] {
        assert!(catalog.get(id).is_none(), "{id} 는 없어야 합니다");
    }
    let ids: Vec<&str> = catalog.services().iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        ["video", "a", "c2"],
        "목록은 카탈로그 순서를 지켜야 합니다"
    );
}

#[test]
fn duplicate_ids_are_rejected() {
    let duplicate = "{\"revision\":1,\"services\":[{\"id\":\"a\",\"name\":\"A\",\"group\":\"other\",\"domains\":[\"a.example\"]},{\"id\":\"a\",\"name\":\"A\",\"group\":\"other\",\"domains\":[\"b.example\"]}]}";
    assert!(Catalog::parse(duplicate).is_err());
    assert!(parse_ids(1, &["a", "b", "a"]).is_err());
}
