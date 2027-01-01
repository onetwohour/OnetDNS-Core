use onetdns_core::test_scratch::ScratchDir;

use super::*;

#[test]
fn query_asks_the_upstreams_in_the_config_file() {
    let dir = ScratchDir::new();
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let path = dir.join("query.toml");
    let addr = upstream.local_addr().unwrap();
    std::fs::write(&path, format!("upstream_urls = [\"udp://{addr}\"]\n")).unwrap();
    let asked = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, from) = upstream.recv_from(&mut buf).ok()?;
        let request = onetdns_proto::Message::parse(&buf[..n]).ok()?;
        let mut reply = onetdns_proto::Message::default();
        reply.header.id = request.header.id;
        reply.header.response = true;
        reply.questions = request.questions.clone();
        upstream.send_to(&reply.try_encode().ok()?, from).ok()?;
        let name = request.questions.first()?.name.to_string();
        Some(name.to_ascii_lowercase())
    });

    let result = query("asked.test".to_string(), None, Some(path.clone()));

    assert!(result.is_ok(), "질의가 실패했습니다: {result:?}");
    assert_eq!(
        asked.join().unwrap().as_deref(),
        Some("asked.test."),
        "설정 파일의 upstream 에 묻지 않았습니다"
    );
}

#[test]
fn the_check_reads_the_zone_files_the_config_names() {
    let dir = ScratchDir::new();
    let config = dir.join("OnetDNS.toml");
    let zone = dir.join("torn.zone");
    let text = "[[zones]]\norigin = \"torn.test\"\nfile = ";
    let file = zone.display().to_string().replace('\\', "/");
    std::fs::write(&config, format!("{text}\"{file}\"\n")).unwrap();
    let check = || check_config(Some(config.clone())).map_err(|error| error.to_string());

    std::fs::write(&zone, "@ IN SOA ns ad").unwrap();
    let error = check().unwrap_err();
    assert!(error.contains("Could not parse DNS zone file"), "{error}");
    let whole = "@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    std::fs::write(&zone, whole).unwrap();
    assert_eq!(check(), Ok(()));
}

#[test]
fn answer_types_read_back_as_query_types() {
    let mut resp = onetdns_proto::Message::default();
    for text in [
        "a.test. 60 IN A 192.0.2.1",
        "a.test. 60 IN HTTPS 1 . alpn=h2",
        "a.test. 60 IN TYPE65280 \\# 2 abcd",
    ] {
        let record = onetdns_authority::parse_records(&format!("{text}\n"), ".").unwrap();
        resp.answers.extend(record.into_records());
    }
    let printed = answer_text(&resp);
    let types: Vec<&str> = printed
        .lines()
        .map(|line| line.split_whitespace().nth(3).unwrap())
        .collect();
    assert_eq!(types, ["A", "HTTPS", "TYPE65280"], "{printed}");
    for (rtype, record) in types.iter().zip(&resp.answers) {
        assert_eq!(parse_qtype(Some(rtype)).unwrap(), record.rtype, "{printed}");
    }
}

#[test]
fn the_check_counts_every_upstream_the_forwarder_asks() {
    let mut cfg = Config::default();
    cfg.upstream_urls = vec!["udp://192.0.2.1:53".to_string()];
    cfg.upstreams = vec!["192.0.2.2".parse().unwrap()];
    assert_eq!(
        upstream_summary(&cfg).as_deref(),
        Some("upstream DNS servers: 2 plain")
    );
    cfg.upstream_urls.push("tls://192.0.2.3".to_string());
    assert_eq!(
        upstream_summary(&cfg).as_deref(),
        Some("upstream DNS servers: 1 encrypted + 2 plain")
    );
    cfg.upstream_urls.clear();
    assert_eq!(
        upstream_summary(&cfg).as_deref(),
        Some("upstream DNS servers: 1 plain")
    );
    cfg.upstreams.clear();
    assert_eq!(upstream_summary(&cfg), None);
}

#[test]
fn the_check_names_each_feature_that_is_on() {
    let features = |text: &str| {
        let mut on = additional_features(&Config::from_toml_str(text).unwrap());
        let plain = additional_features(&Config::default());
        on.retain(|feature| !plain.contains(feature));
        on
    };
    assert_eq!(features(""), [""; 0]);
    for (text, feature) in [
        ("block_aaaa = true", "AAAA responses disabled"),
        ("ecs_mode = \"strip\"", "remove client subnet"),
        (
            "ecs_mode = \"send\"\necs_custom_ip = \"192.0.2.0\"",
            "send client subnet",
        ),
        ("safe_browsing = true", "dangerous-site blocking"),
        ("parental_control = true", "parental control"),
        ("anonymize_client_ip = true", "query log anonymization"),
        (
            "fallback_upstreams = [\"192.0.2.1\"]",
            "fallback upstream DNS servers",
        ),
        (
            "[[stub_zones]]\nsuffix = \"lan\"\nservers = [\"192.0.2.1\"]",
            "1 stub zones sent to separate DNS servers",
        ),
    ] {
        assert_eq!(features(text), [feature], "{text}");
    }
}

#[test]
fn a_printed_account_reads_back_whatever_its_name_holds() {
    let login = "a\"b\\c\td";
    let parsed = onetdns_config::toml::parse(&user_snippet(login, "hash")).unwrap();
    let users = parsed.get("users").and_then(|users| users.as_array());
    let name = users.and_then(|users| users.first()?.get("name")?.as_str());
    assert_eq!(
        name,
        Some(login),
        "출력한 계정의 이름이 그대로 읽히지 않습니다"
    );
}
