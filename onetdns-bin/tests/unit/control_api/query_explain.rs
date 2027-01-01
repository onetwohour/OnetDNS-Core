use super::*;
use onetdns_filter::{build_from_str, ClientPolicy};
use onetdns_policy::{Rule, RuleEngine, WasmPolicy};

const FORWARD: &str = "backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n";

struct Preview {
    policy: PolicyEngine,
    filter: SnapshotCell<BlockEngine>,
    cfg: Config,
    zones: ZoneStore,
}

impl Preview {
    fn new(config: &str) -> Self {
        Self {
            policy: PolicyEngine::new(RuleEngine::default(), vec![]),
            filter: SnapshotCell::from_pointee(BlockEngine::empty(BlockResponse::NxDomain)),
            cfg: Config::from_toml_str(config).unwrap(),
            zones: ZoneStore::new(),
        }
    }

    fn filtering(self, engine: BlockEngine) -> Self {
        self.filter.store(std::sync::Arc::new(engine));
        self
    }

    fn deciding(self, action: Action, suffix: &str) -> Self {
        let rule = Rule {
            suffixes: vec![Name::from_str(suffix).unwrap()],
            ..Rule::new(action)
        };
        Self {
            policy: PolicyEngine::new(RuleEngine::new(vec![rule]).unwrap(), vec![]),
            ..self
        }
    }

    fn explain(&self, body: &str) -> Shown {
        Shown(explain_query(
            &self.policy,
            &self.filter,
            &self.cfg,
            &self.zones,
            body,
        ))
    }

    fn simulate(&self, body: &str) -> Shown {
        Shown(simulate_policy(&self.policy, &self.filter, body))
    }

    fn both(&self, body: &str) -> [(&'static str, Shown); 2] {
        [
            ("simulate_policy", self.simulate(body)),
            ("explain_query", self.explain(body)),
        ]
    }
}

struct Shown(String);

impl Shown {
    fn texts<const N: usize>(&self, keys: [&str; N]) -> [String; N] {
        let shown = json::parse(&self.0).unwrap();
        let text = |key| shown.get(key).and_then(Json::as_str).unwrap_or_default();
        keys.map(|key| text(key).to_string())
    }

    fn text(&self, key: &str) -> String {
        let [text] = self.texts([key]);
        text
    }

    /// The stage of each step, with the action or the rule it matched.
    fn matched(&self) -> Vec<[String; 2]> {
        let shown = json::parse(&self.0).unwrap();
        let Some(Json::Arr(steps)) = shown.get("matched") else {
            panic!("{}", self.0);
        };
        let text = |step: &Json, key| step.get(key).and_then(Json::as_str).map(String::from);
        let by = |step| text(step, "action").or_else(|| text(step, "rule"));
        let steps = steps.iter();
        steps
            .map(|step| [text(step, "stage").unwrap(), by(step).unwrap_or_default()])
            .collect()
    }
}

fn answered(rcode: &str, route: &str) -> [String; 2] {
    [rcode, route].map(String::from)
}

#[test]
fn a_preview_shows_what_the_policy_and_then_the_filter_decide() {
    let rules = [
        ("", "allow", "NOERROR", "forward"),
        ("||q.example^", "block", "NXDOMAIN", "blocked"),
        (
            "||q.example^$dnsrewrite=REFUSED",
            "block",
            "REFUSED",
            "blocked",
        ),
        (
            "||q.example^$dnsrewrite=NORESPONSE",
            "block",
            "DROPPED",
            "blocked",
        ),
        (
            "||q.example^$dnsrewrite=192.0.2.9",
            "rewrite",
            "NOERROR",
            "rewrite",
        ),
    ];
    let actions = [
        (Action::Continue, "continue", "", ""),
        (Action::Allow, "allow", "NOERROR", "forward"),
        (Action::Block, "block", "NXDOMAIN", "blocked"),
        (Action::Refuse, "refuse", "REFUSED", "refused"),
        (
            Action::Rewrite([192, 0, 2, 7].into()),
            "rewrite:192.0.2.7",
            "NOERROR",
            "rewrite",
        ),
    ];
    for (rule, filtered, rcode, route) in rules {
        for (action, policy, policy_rcode, policy_route) in actions {
            let preview = Preview::new(FORWARD)
                .filtering(build_from_str(rule, "", BlockResponse::NxDomain))
                .deciding(action, "q.example");
            let case = format!("{policy} {rule}");
            let shown = preview.explain("{\"qname\":\"q.example\"}");
            let stage = format!("filter:{}", shown.text("filter_stage"));
            let mut steps = vec![[stage, shown.text("filter_matched")]];
            let (decision, expected) = if policy == "continue" {
                (filtered, answered(rcode, route))
            } else {
                steps.insert(0, ["policy", policy].map(String::from));
                (policy, answered(policy_rcode, policy_route))
            };
            assert_eq!(shown.texts(["rcode", "route"]), expected, "{case}");
            assert_eq!(shown.matched(), steps, "{case}");
            assert_eq!(shown.text("filter_matched").is_empty(), rule.is_empty());
            let silent = shown.text("resolution").contains("without a response");
            assert_eq!(silent, expected[0] == "DROPPED", "{case}");
            for (preview, shown) in preview.both("{\"qname\":\"q.example\"}") {
                assert_eq!(
                    shown.texts(["policy", "filter", "decision"]),
                    [policy, filtered, decision],
                    "{preview}: {case}"
                );
            }
        }
    }
}

#[test]
fn a_block_is_shown_with_the_configured_block_response() {
    for (response, rcode) in [
        (BlockResponse::ZeroIp, "NOERROR"),
        (BlockResponse::Refused, "REFUSED"),
        (BlockResponse::NxDomain, "NXDOMAIN"),
    ] {
        let by_filter =
            Preview::new(FORWARD).filtering(build_from_str("||q.example^", "", response));
        let by_policy = Preview::new(FORWARD)
            .filtering(BlockEngine::empty(response))
            .deciding(Action::Block, "q.example");
        for preview in [by_filter, by_policy] {
            let shown = preview.explain("{\"qname\":\"q.example\"}");
            let expected = answered(rcode, "blocked");
            assert_eq!(
                shown.texts(["rcode", "route"]),
                expected,
                "실제로 나가는 응답과 다르게 설명했습니다: {}",
                shown.0
            );
        }
    }
}

#[test]
fn aaaa_is_shown_answered_before_the_policy() {
    let silent = "||q.example^$dnsrewrite=NORESPONSE";
    let preview = Preview::new(&format!("{FORWARD}block_aaaa = true\n")).filtering(build_from_str(
        silent,
        "",
        BlockResponse::NxDomain,
    ));
    let ask = |qname: &str, qtype: &str| {
        let shown = preview.explain(&format!("{{\"qname\":\"{qname}\",\"qtype\":\"{qtype}\"}}"));
        shown.texts(["decision", "rcode", "resolution"])
    };
    for qname in ["other.example", "q.example"] {
        assert_eq!(
            ask(qname, "AAAA"),
            ["block", "NOERROR", "blocked before resolution"]
        );
    }
    assert_eq!(ask("other.example", "A")[..2], ["allow", "NOERROR"]);
}

#[test]
fn a_name_is_shown_going_where_the_chains_send_it() {
    let zone = "@ IN SOA ns1 h 1 3600 600 86400 300\n@ IN NS ns1\nwww IN A 192.0.2.10\n";
    let zone = onetdns_authority::parse_zone(zone, "d.test").unwrap();
    let route = |config: &str, qname: &str| {
        let preview = Preview {
            zones: ZoneStore::from_iter([zone.clone()]),
            ..Preview::new(config)
        };
        let shown = preview.explain(&format!("{{\"qname\":\"{qname}\"}}"));
        shown.texts(["route", "resolution"])
    };
    let served = format!("{FORWARD}zones_dir = \"zones\"\n");
    assert_eq!(
        route(&served, "WWW.d.test"),
        ["authority", "local authoritative zone d.test"]
    );
    assert_eq!(
        route(FORWARD, "www.d.test"),
        ["forward", "forward to [192.0.2.1]"],
        "영역 원본이 없는 서버의 체인에는 영역 계층이 없습니다"
    );
    let urls = "backend = \"forward\"\nupstreams = [\"192.0.2.1\"]\n\
                upstream_urls = [\"tls://192.0.2.2\"]\n";
    assert_eq!(
        route(urls, "other.example")[1],
        "forward to [192.0.2.1, tls://192.0.2.2]"
    );
    assert_eq!(
        route("backend = \"recurse\"\n", "other.example")[0],
        "recurse"
    );
    let split = "backend = \"split\"\nupstreams = [\"192.0.2.1\"]\n";
    assert_eq!(route(split, "other.example")[0], "split");
}

#[test]
fn a_client_is_shown_the_upstreams_of_its_profile() {
    let preview = Preview::new(
        "backend = \"recurse\"\n\
         [[clients]]\nname = \"kids\"\nids = [\"192.0.2.0/25\"]\n\
         [[clients]]\nname = \"lan\"\nids = [\"192.0.2.0/24\"]\nupstreams = [\"198.51.100.53\"]\n",
    );
    let ask = |client: &str| {
        let shown = preview.explain(&format!(
            "{{\"qname\":\"other.example\",\"client\":\"{client}\"}}"
        ));
        shown.texts(["route", "resolution"])
    };
    assert_eq!(
        ask("192.0.2.200"),
        ["client_route", "forward to [198.51.100.53]"],
        "프로필에 업스트림이 있는 클라이언트는 그 업스트림으로 간다고 설명해야 합니다"
    );
    assert_eq!(
        ask("192.0.2.1")[0],
        "recurse",
        "업스트림이 없는 첫 프로필의 클라이언트는 서버의 방식으로 해석한다고 설명해야 합니다"
    );
}

#[test]
fn a_name_under_a_stub_zone_is_shown_going_to_its_servers() {
    let preview = Preview::new(
        "[[stub_zones]]\nsuffix = \"corp.test\"\nservers = [\"192.0.2.53\"]\n\
         [[stub_zones]]\nsuffix = \"lab.corp.test\"\nservers = [\"192.0.2.54\"]\n\
         [[clients]]\nname = \"lan\"\nids = [\"192.0.2.0/24\"]\nupstreams = [\"198.51.100.53\"]\n\
         [[dynamic_records]]\nname = \"pool.corp.test\"\nvalues = [\"192.0.2.80\"]\n",
    );
    let ask = |qname: &str, qtype: &str| {
        let shown = preview.explain(&format!(
            "{{\"qname\":\"{qname}\",\"qtype\":\"{qtype}\",\"client\":\"192.0.2.1\"}}"
        ));
        shown.texts(["route", "resolution"])
    };
    assert_eq!(
        ask("POOL.corp.test.", "A")[0],
        "dynamic_record",
        "동적 레코드가 stub 영역보다 먼저 답합니다"
    );
    assert_eq!(ask("pool.corp.test", "AAAA")[0], "stub_zone");
    assert_eq!(
        ask("host.corp.test", "A"),
        [
            "stub_zone",
            "forward to [192.0.2.53] for stub zone corp.test"
        ]
    );
    assert_eq!(
        ask("a.lab.corp.test", "A")[1],
        "forward to [192.0.2.54] for stub zone lab.corp.test",
        "가장 긴 접미사의 스텁 영역으로 간다고 설명해야 합니다"
    );
    assert_eq!(
        ask("notcorp.test", "A")[0],
        "client_route",
        "레이블 경계가 아닌 접미사는 스텁 영역이 아닙니다"
    );
}

#[test]
fn a_name_matches_policy_rules_however_it_is_written() {
    let preview = Preview::new(FORWARD).deciding(Action::Block, "blocked.example");
    for qname in ["Sub.Blocked.EXAMPLE", "\\\\255.blocked.example"] {
        for (preview, shown) in preview.both(&format!("{{\"qname\":\"{qname}\"}}")) {
            assert_eq!(shown.text("policy"), "block", "{preview}: {qname}");
        }
    }
}

#[test]
fn a_client_is_found_however_its_id_is_typed() {
    let client = ClientPolicy::with_options(
        vec![],
        vec!["Kid".to_string(), "AA-BB-CC-DD-EE-0F".to_string()],
        vec![],
        &["tracker.example".to_string()],
        &[],
        false,
        None,
    );
    let preview = Preview::new(FORWARD)
        .filtering(BlockEngine::empty(BlockResponse::NxDomain).with_clients(vec![client]));
    for (typed, filtered) in [
        ("", "allow"),
        ("kid", "block"),
        ("KID", "block"),
        ("aa:bb:cc:dd:ee:0f", "block"),
        ("AA-BB-CC-DD-EE-0F", "block"),
    ] {
        let id = format!("{{\"qname\":\"tracker.example\",\"client_id\":\"{typed}\"}}");
        for (preview, shown) in preview.both(&id) {
            assert_eq!(shown.text("filter"), filtered, "{preview}: {typed}");
        }
    }
}

#[test]
fn a_preview_answers_only_for_what_was_asked() {
    let preview = Preview::new(FORWARD);
    for (body, refusal) in [
        ("", "qname is required"),
        (r#"{"qname":""}"#, "qname is required"),
        (r#"{"qname":"a..b"}"#, "qname is malformed"),
        (
            r#"{"qname":"tv.example","qtype":"NOPE"}"#,
            "qtype is malformed",
        ),
        (
            r#"{"qname":"tv.example","client":"192.0.2.300"}"#,
            "client is malformed",
        ),
    ] {
        for (preview, shown) in preview.both(body) {
            let expected = format!("{{\"error\":\"{refusal}\"}}");
            assert_eq!(shown.0, expected, "{preview}: {body}");
        }
    }
    let asked = ["client", "transport", "qname", "qtype"];
    let shown = preview.explain(r#"{"qname":"tv.example"}"#);
    assert_eq!(
        shown.texts(asked),
        ["127.0.0.1", "do53-udp", "tv.example", "A"]
    );
    let shown = preview.explain(r#"{"qname":"tv.example","client":"192.0.2.30","qtype":"mx"}"#);
    assert_eq!(
        shown.texts(asked),
        ["192.0.2.30", "do53-udp", "tv.example", "MX"]
    );
}

#[test]
fn a_policy_plugin_is_given_the_client_id() {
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
    let plugin = WasmPolicy::from_wasm(&wat::parse_str(BLOCK_WITH_ID).unwrap()).unwrap();
    let preview = Preview {
        policy: PolicyEngine::new(RuleEngine::default(), vec![plugin]),
        ..Preview::new(FORWARD)
    };
    for (body, policy) in [
        (r#"{"qname":"tv.example"}"#, "continue"),
        (r#"{"qname":"tv.example","client_id":"tv"}"#, "block"),
    ] {
        for (preview, shown) in preview.both(body) {
            assert_eq!(shown.text("policy"), policy, "{preview}: {body}");
        }
    }
}
