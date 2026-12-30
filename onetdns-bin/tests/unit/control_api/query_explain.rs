use super::*;
use onetdns_config::Config;
use onetdns_core::test_scratch::ScratchDir;

#[test]
/// The block rcode follows the configured block mode, and a name in a local zone is answered by
/// the zone, not forwarded; an explanation that differs would contradict the real response on
/// the same screen.
fn explain_matches_block_response_and_local_zone() {
    let scratch = ScratchDir::new();
    let policy = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let filter = |response| {
        onetdns_filter::SharedFilter::from_pointee(onetdns_filter::build_from_str(
            "||ads.example^",
            "",
            response,
        ))
    };
    let dir = scratch.to_string_lossy().replace('\\', "/");
    let cfg = |backend: &str| {
        Config::from_toml_str(&format!(
            "backend = \"{backend}\"\nupstreams = [\"192.0.2.1\"]\nzones_dir = \"{dir}\"\n"
        ))
        .unwrap()
    };
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        "$ORIGIN d.test.\n@ 300 IN SOA ns1 h 1 3600 600 86400 300\n@ 300 IN NS ns1\nwww 300 IN A 192.0.2.10\n",
        "d.test",
    )
    .unwrap()]);
    let ask = |flt: &onetdns_filter::SharedFilter, cfg: &Config, qname: &str| {
        let out = explain_query(
            &policy,
            flt,
            cfg,
            &zones,
            &format!("{{\"qname\":\"{qname}\"}}"),
        );
        let j = onetdns_core::json::parse(&out).unwrap();
        let field = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        (field("rcode"), field("route"))
    };
    let forward = cfg("forward");

    let zero = filter(onetdns_core::BlockResponse::ZeroIp);
    assert_eq!(
        ask(&zero, &forward, "ads.example"),
        ("NOERROR".to_string(), "blocked".to_string())
    );
    let nx = filter(onetdns_core::BlockResponse::NxDomain);
    assert_eq!(
        ask(&nx, &forward, "ads.example"),
        ("NXDOMAIN".to_string(), "blocked".to_string())
    );
    assert_eq!(ask(&nx, &forward, "www.d.test").1, "authority");
    assert_eq!(ask(&nx, &forward, "other.example").1, "forward");
    assert_eq!(ask(&nx, &cfg("recurse"), "other.example").1, "recurse");
}

#[test]
/// The live path forwards a client whose profile has upstreams there, whatever the backend; an
/// explanation naming the server's path would send the operator to the wrong place.
fn explain_names_the_upstreams_of_the_clients_profile() {
    let policy = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::build_from_str(
        "",
        "",
        onetdns_core::BlockResponse::NxDomain,
    ));
    let cfg = Config::from_toml_str(
        "backend = \"recurse\"\n\
         [[clients]]\nname = \"kids\"\nids = [\"192.0.2.0/25\"]\n\
         [[clients]]\nname = \"lan\"\nids = [\"192.0.2.0/24\"]\nupstreams = [\"198.51.100.53\"]\n",
    )
    .unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let ask = |client: &str| {
        let out = explain_query(
            &policy,
            &filter,
            &cfg,
            &zones,
            &format!("{{\"qname\":\"other.example\",\"client\":\"{client}\"}}"),
        );
        let j = onetdns_core::json::parse(&out).unwrap();
        let field = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        (field("route"), field("resolution"))
    };
    assert_eq!(
        ask("192.0.2.200"),
        (
            "client_route".to_string(),
            "forward to [198.51.100.53]".to_string()
        ),
        "프로필에 업스트림이 있는 클라이언트는 그 업스트림으로 간다고 설명해야 합니다"
    );
    assert_eq!(
        ask("192.0.2.1").0,
        "recurse",
        "업스트림이 없는 첫 프로필의 클라이언트는 서버의 방식으로 해석한다고 설명해야 합니다"
    );
}

#[test]
/// With `block_aaaa`, the query path answers an AAAA question with no records before the policy
/// and the filter run, so an explanation that forwards it would name a path no query takes.
fn explain_shows_aaaa_answered_before_the_policy() {
    let policy = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::build_from_str(
        "",
        "",
        onetdns_core::BlockResponse::NxDomain,
    ));
    let cfg = Config::from_toml_str("upstreams = [\"192.0.2.1\"]\nblock_aaaa = true\n").unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let ask = |qtype: &str| {
        let out = explain_query(
            &policy,
            &filter,
            &cfg,
            &zones,
            &format!("{{\"qname\":\"other.example\",\"qtype\":\"{qtype}\"}}"),
        );
        let j = onetdns_core::json::parse(&out).unwrap();
        let field = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        [field("decision"), field("rcode"), field("route")]
    };
    assert_eq!(ask("AAAA"), ["block", "NOERROR", "blocked"]);
    assert_eq!(ask("A"), ["allow", "NOERROR", "forward"]);
}

#[test]
/// The stub layer wraps the server's chain and every client route, so a name under a stub zone
/// goes to that zone's servers even for a client with its own upstreams.
fn explain_sends_names_under_a_stub_zone_to_its_servers() {
    let policy = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::build_from_str(
        "",
        "",
        onetdns_core::BlockResponse::NxDomain,
    ));
    let cfg = Config::from_toml_str(
        "[[stub_zones]]\nsuffix = \"corp.test\"\nservers = [\"192.0.2.53\"]\n\
         [[stub_zones]]\nsuffix = \"lab.corp.test\"\nservers = [\"192.0.2.54\"]\n\
         [[clients]]\nname = \"lan\"\nids = [\"192.0.2.0/24\"]\nupstreams = [\"198.51.100.53\"]\n\
         [[dynamic_records]]\nname = \"pool.corp.test\"\nvalues = [\"192.0.2.80\"]\n",
    )
    .unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let ask = |qname: &str, qtype: &str| {
        let out = explain_query(
            &policy,
            &filter,
            &cfg,
            &zones,
            &format!("{{\"qname\":\"{qname}\",\"qtype\":\"{qtype}\",\"client\":\"192.0.2.1\"}}"),
        );
        let j = onetdns_core::json::parse(&out).unwrap();
        let field = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        (field("route"), field("resolution"))
    };
    let route = |qname: &str| ask(qname, "A");
    assert_eq!(
        route("POOL.corp.test.").0,
        "dynamic_record",
        "동적 레코드가 stub 영역보다 먼저 답합니다"
    );
    assert_eq!(ask("pool.corp.test", "AAAA").0, "stub_zone");
    assert_eq!(
        route("host.corp.test"),
        (
            "stub_zone".to_string(),
            "forward to [192.0.2.53] for stub zone corp.test".to_string()
        )
    );
    assert_eq!(
        route("a.lab.corp.test").1,
        "forward to [192.0.2.54] for stub zone lab.corp.test",
        "가장 긴 접미사의 스텁 영역으로 간다고 설명해야 합니다"
    );
    assert_eq!(
        route("notcorp.test").0,
        "client_route",
        "레이블 경계가 아닌 접미사는 스텁 영역이 아닙니다"
    );
}

#[test]
/// An explanation with the block rcode would make the operator expect an answer that never
/// comes. A name the policy decides skips the filter, so it must not be explained as no
/// response.
fn explain_reports_noresponse_as_dropped() {
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::build_from_str(
        "||quiet.example^$dnsrewrite=NORESPONSE",
        "",
        onetdns_core::BlockResponse::NxDomain,
    ));
    let cfg =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n").unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let ask = |policy: &onetdns_policy::PolicyEngine| {
        let out = explain_query(
            policy,
            &filter,
            &cfg,
            &zones,
            "{\"qname\":\"quiet.example\"}",
        );
        let j = onetdns_core::json::parse(&out).unwrap();
        let field = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        (
            field("decision"),
            field("rcode"),
            field("filter_stage"),
            field("resolution"),
        )
    };

    let open = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let (decision, rcode, stage, resolution) = ask(&open);
    assert_eq!(decision, "block");
    assert_eq!(rcode, "DROPPED");
    assert_eq!(stage, "noresponse");
    assert!(resolution.contains("without a response"), "{resolution}");
    let simulated = simulate_policy(&open, &filter, "{\"qname\":\"quiet.example\"}");
    assert!(
        simulated.contains("\"filter\":\"block\"")
            && simulated.contains("\"filter_stage\":\"noresponse\""),
        "{simulated}"
    );

    let allowing = onetdns_policy::PolicyEngine::new(
        onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule::new(
            onetdns_policy::Action::Allow,
        )
        .with_suffixes(&["quiet.example".to_string()])]),
        vec![],
    );
    let (decision, rcode, _, _) = ask(&allowing);
    assert_eq!(decision, "allow");
    assert_eq!(
        rcode, "NOERROR",
        "정책이 허용한 이름을 무응답으로 설명했습니다"
    );
}

#[test]
/// Otherwise the preview would lie.
fn simulate_policy_normalizes_qname_like_live_path() {
    let policy = onetdns_policy::PolicyEngine::new(
        onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule::new(
            onetdns_policy::Action::Block,
        )
        .with_suffixes(&["blocked.example".to_string()])]),
        vec![],
    );
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::BlockEngine::empty(
        onetdns_core::BlockResponse::NxDomain,
    ));
    let out = simulate_policy(&policy, &filter, "{\"qname\":\"Sub.Blocked.EXAMPLE\"}");
    assert!(
        out.contains("\"policy\":\"block\""),
        "대소문자 섞인 입력도 실경로처럼 소문자 정규화 후 평가: {out}"
    );
}

#[test]
fn a_policy_block_is_explained_with_the_configured_block_response() {
    let policy = onetdns_policy::PolicyEngine::new(
        onetdns_policy::RuleEngine::new(vec![onetdns_policy::Rule::new(
            onetdns_policy::Action::Block,
        )
        .with_suffixes(&["blocked.example".to_string()])]),
        vec![],
    );
    let cfg =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n").unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    for (response, rcode) in [
        (onetdns_core::BlockResponse::ZeroIp, "NOERROR"),
        (onetdns_core::BlockResponse::Refused, "REFUSED"),
        (onetdns_core::BlockResponse::NxDomain, "NXDOMAIN"),
    ] {
        let filter = onetdns_filter::SharedFilter::from_pointee(
            onetdns_filter::BlockEngine::empty(response),
        );
        let out = explain_query(
            &policy,
            &filter,
            &cfg,
            &zones,
            "{\"qname\":\"blocked.example\"}",
        );
        let j = onetdns_core::json::parse(&out).unwrap();
        assert_eq!(
            j.get("rcode").and_then(|v| v.as_str()),
            Some(rcode),
            "{response:?}: 정책 차단을 실제로 나가는 응답과 다르게 설명했습니다: {out}"
        );
    }
}

#[test]
fn policy_previews_find_a_client_however_its_id_is_typed() {
    let policy = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let filter = onetdns_filter::SharedFilter::from_pointee(
        onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain).with_clients(
            vec![onetdns_filter::ClientPolicy::with_options(
                vec![],
                vec!["Kid".to_string(), "AA-BB-CC-DD-EE-0F".to_string()],
                vec![],
                &["tracker.example".to_string()],
                &[],
                false,
                None,
            )],
        ),
    );
    let cfg =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n").unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let previews: [(&str, &dyn Fn(&str) -> String); 2] = [
        ("simulate_policy", &|body| {
            simulate_policy(&policy, &filter, body)
        }),
        ("explain_query", &|body| {
            explain_query(&policy, &filter, &cfg, &zones, body)
        }),
    ];
    for (preview, run) in previews {
        let without = run("{\"qname\":\"tracker.example\"}");
        assert!(
            !without.contains("\"filter\":\"block"),
            "대조군이 무효입니다: ID 가 없으면 그 클라이언트 규칙은 적용되지 않아야 합니다({preview}): {without}"
        );
        for typed in ["kid", "KID", "aa:bb:cc:dd:ee:0f", "AA-BB-CC-DD-EE-0F"] {
            let with_id = run(&format!(
                "{{\"qname\":\"tracker.example\",\"client_id\":\"{typed}\"}}"
            ));
            assert!(
                with_id.contains("\"filter\":\"block"),
                "클라이언트 ID 를 어떻게 적든 그 클라이언트 규칙이 반영돼야 합니다({preview}): {typed}: {with_id}"
            );
        }
    }
}

/// An address that cannot be read must not turn into an answer about this computer.
#[test]
fn policy_previews_answer_only_for_the_address_asked_about() {
    let policy = onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::BlockEngine::empty(
        onetdns_core::BlockResponse::NxDomain,
    ));
    let cfg =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n").unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let explain = |body: &str| explain_query(&policy, &filter, &cfg, &zones, body);

    let malformed = r#"{"qname":"tv.example","client":"192.0.2.300"}"#;
    let refused = r#"{"error":"client is malformed"}"#;
    assert_eq!(explain(malformed), refused);
    assert_eq!(simulate_policy(&policy, &filter, malformed), refused);

    let out = explain(r#"{"qname":"tv.example","client":"192.0.2.30"}"#);
    let j = onetdns_core::json::parse(&out).unwrap();
    let field = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    assert_eq!(field("client"), "192.0.2.30");
    assert_eq!(field("transport"), "do53-udp");
}

#[test]
fn policy_previews_give_the_client_id_to_policy_plugins() {
    const BLOCK_WITH_ID: &str = r#"
            (module
              (memory (export "memory") 1)
              (global $next (mut i32) (i32.const 1024))
              (func (export "alloc") (param $len i32) (result i32)
                (local $p i32)
                (local.set $p (global.get $next))
                (global.set $next (i32.add (global.get $next) (local.get $len)))
                (local.get $p))
              (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
                (if (result i32)
                    (i32.load16_u (i32.add (local.get $ptr) (i32.const 34)))
                  (then (i32.const 2))
                  (else (i32.const 0)))))
        "#;
    let plugin =
        onetdns_policy::WasmPolicy::from_wasm(&wat::parse_str(BLOCK_WITH_ID).unwrap()).unwrap();
    let policy =
        onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![plugin]);
    let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::BlockEngine::empty(
        onetdns_core::BlockResponse::NxDomain,
    ));
    let cfg =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n").unwrap();
    let zones = onetdns_authority::ZoneStore::new();
    let previews: [(&str, &dyn Fn(&str) -> String); 2] = [
        ("simulate_policy", &|body| {
            simulate_policy(&policy, &filter, body)
        }),
        ("explain_query", &|body| {
            explain_query(&policy, &filter, &cfg, &zones, body)
        }),
    ];
    for (preview, run) in previews {
        let without = run("{\"qname\":\"tv.example\"}");
        let with_id = run("{\"qname\":\"tv.example\",\"client_id\":\"tv\"}");
        assert!(
            without.contains("\"policy\":\"continue\""),
            "대조군이 무효입니다: ID 가 없으면 플러그인이 차단하지 않아야 합니다({preview}): {without}"
        );
        assert!(
            with_id.contains("\"policy\":\"block\""),
            "미리보기도 실제 질의처럼 클라이언트 ID 를 플러그인에 넘겨야 합니다({preview}): {with_id}"
        );
    }
}
