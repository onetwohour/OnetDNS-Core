//! Verdict preview and explanation for the management API.

use onetdns_config::{BackendKind, Config};

use crate::native::config::qtype_numbers;
use crate::{native, os::localtime};

/// Without sending a query.
pub(crate) fn simulate_policy(
    policy: &onetdns_policy::PolicyEngine,
    filter: &onetdns_filter::SharedFilter,
    body: &str,
) -> String {
    use onetdns_core::{
        canonical_client_id, ClientId, ClientInfo, FilterEngine, FilterVerdict, Transport,
    };
    let j = onetdns_core::json::parse(body).unwrap_or(onetdns_core::json::Json::Null);
    let gets = |k: &str, d: &str| -> String {
        j.get(k)
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| d.to_string())
    };
    let Ok(client) = gets("client", "127.0.0.1").parse::<std::net::IpAddr>() else {
        return "{\"error\":\"client is malformed\"}".to_string();
    };

    let client_id = j
        .get("client_id")
        .and_then(|v| v.as_str())
        .map(canonical_client_id);
    let qname = gets("qname", "");
    if qname.is_empty() {
        return "{\"error\":\"qname is required\"}".to_string();
    }
    let Some(qtype) = requested_qtype(&gets("qtype", "A")) else {
        return "{\"error\":\"qtype is malformed\"}".to_string();
    };

    let name = match onetdns_proto::Name::from_str(&qname) {
        Ok(n) => n,
        Err(_) => return "{\"error\":\"qname is malformed\"}".to_string(),
    };

    let Some(policy_qname) = native::normalized_text_name(&name) else {
        return "{\"error\":\"Names that cannot be written in UTF-8 are excluded from policy evaluation\"}"
            .to_string();
    };

    let now = std::time::SystemTime::now();
    let pin = onetdns_policy::PolicyInput {
        client,
        qname: &policy_qname,
        qtype,
        unix_time: localtime::unix_seconds(now),
        local_minute_of_week: localtime::local_minute_of_week(now),
        transport: onetdns_policy::QueryTransport::Do53Udp,
        client_id: client_id.as_deref(),
        authenticated: false,
    };
    let pol = match policy.evaluate(&pin) {
        onetdns_policy::Action::Continue => "continue".to_string(),
        onetdns_policy::Action::Allow => "allow".to_string(),
        onetdns_policy::Action::Block => "block".to_string(),
        onetdns_policy::Action::Refuse => "refuse".to_string(),
        onetdns_policy::Action::Rewrite(ip) => format!("rewrite:{ip}"),
    };
    let ci = ClientInfo {
        source_ip: client,
        client_id: client_id.as_deref().map(ClientId::from),
        transport: Transport::Do53Udp,
        authenticated: false,
    };

    let exp = filter
        .load()
        .explain(&name, onetdns_proto::RecordType(qtype), &ci);
    let flt = match &exp.verdict {
        FilterVerdict::Allow => "allow",
        FilterVerdict::Block(_) | FilterVerdict::Drop => "block",
        FilterVerdict::Rewrite(_) => "rewrite",
    };
    let stage = exp.stage.as_str();
    let matched_json = match &exp.matched {
        Some(m) => onetdns_core::json::escape(m),
        None => "null".to_string(),
    };
    let list_json = match &exp.source {
        Some(list) => onetdns_core::json::escape(list),
        None => "null".to_string(),
    };

    let decision = if pol != "continue" {
        pol.clone()
    } else {
        flt.to_string()
    };
    format!(
        "{{\"policy\":{},\"filter\":{},\"filter_stage\":{},\"filter_matched\":{matched_json},\"filter_list\":{list_json},\"decision\":{}}}",
        onetdns_core::json::escape(&pol),
        onetdns_core::json::escape(flt),
        onetdns_core::json::escape(stage),
        onetdns_core::json::escape(&decision),
    )
}

pub(crate) fn backend_label(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::Recurse => "recurse",
        BackendKind::Forward => "forward",
        BackendKind::Split => "split",
    }
}

/// The backend and upstreams come from the config at call time; values captured at boot would
/// explain the old path after a config change.
///
/// `cfg` and `zones` are the ones in effect now.
#[expect(clippy::too_many_lines)]
pub(crate) fn explain_query(
    policy: &onetdns_policy::PolicyEngine,
    filter: &onetdns_filter::SharedFilter,
    cfg: &Config,
    zones: &onetdns_authority::ZoneStore,
    body: &str,
) -> String {
    use onetdns_core::{canonical_client_id, ClientId, ClientInfo, FilterVerdict, Transport};
    let esc = onetdns_core::json::escape;
    let j = onetdns_core::json::parse(body).unwrap_or(onetdns_core::json::Json::Null);
    let gets = |k: &str, d: &str| -> String {
        j.get(k)
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| d.to_string())
    };
    let Ok(client) = gets("client", "127.0.0.1").parse::<std::net::IpAddr>() else {
        return "{\"error\":\"client is malformed\"}".to_string();
    };
    let client_id = j
        .get("client_id")
        .and_then(|v| v.as_str())
        .map(canonical_client_id);
    let qname = gets("qname", "");
    if qname.is_empty() {
        return "{\"error\":\"qname is required\"}".to_string();
    }
    let Some(qtype) = requested_qtype(&gets("qtype", "A")) else {
        return "{\"error\":\"qtype is malformed\"}".to_string();
    };
    let name = match onetdns_proto::Name::from_str(&qname) {
        Ok(n) => n,
        Err(_) => return "{\"error\":\"qname is malformed\"}".to_string(),
    };
    let ci = ClientInfo {
        source_ip: client,
        client_id: client_id.as_deref().map(ClientId::from),
        transport: Transport::Do53Udp,
        authenticated: false,
    };

    let Some(policy_qname) = native::normalized_text_name(&name) else {
        return "{\"error\":\"Names that cannot be written in UTF-8 are excluded from policy evaluation\"}"
            .to_string();
    };
    let now = std::time::SystemTime::now();
    let pin = onetdns_policy::PolicyInput {
        client,
        qname: &policy_qname,
        qtype,
        unix_time: localtime::unix_seconds(now),
        local_minute_of_week: localtime::local_minute_of_week(now),
        transport: onetdns_policy::QueryTransport::Do53Udp,
        client_id: client_id.as_deref(),
        authenticated: false,
    };
    let pol = match policy.evaluate(&pin) {
        onetdns_policy::Action::Continue => "continue".to_string(),
        onetdns_policy::Action::Allow => "allow".to_string(),
        onetdns_policy::Action::Block => "block".to_string(),
        onetdns_policy::Action::Refuse => "refuse".to_string(),
        onetdns_policy::Action::Rewrite(ip) => format!("rewrite:{ip}"),
    };

    let eng = filter.load();
    let filter_client = eng.client(ci);
    let exp = filter_client.explain(&name, onetdns_proto::RecordType(qtype));
    let flt = match &exp.verdict {
        FilterVerdict::Allow => "allow",
        FilterVerdict::Block(_) | FilterVerdict::Drop => "block",
        FilterVerdict::Rewrite(_) => "rewrite",
    };
    let stage = exp.stage.as_str();
    let matched_json = exp
        .matched
        .as_deref()
        .map(esc)
        .unwrap_or_else(|| "null".to_string());
    let list_json = exp
        .source
        .as_deref()
        .map(esc)
        .unwrap_or_else(|| "null".to_string());
    let safe_search = filter_client.safe_search();

    let decided = if cfg.block_aaaa && qtype == onetdns_proto::RecordType::AAAA.0 {
        // The query path answers these with no records before the policy and the filter run.
        Decided {
            decision: "block".to_string(),
            rcode: "NOERROR".to_string(),
            dropped: false,
            stages: vec!["{\"stage\":\"block_aaaa\"}".to_string()],
        }
    } else {
        Decided::by(&pol, &exp, eng.default_block(), qtype)
    };
    let Decided {
        decision,
        rcode,
        dropped,
        stages,
    } = decided;

    let backend = backend_label(cfg.backend);
    let authority = cfg
        .has_zone_sources()
        .then(|| zones.zone_answering(&name, onetdns_proto::RecordType(qtype)))
        .flatten()
        .map(|zone| zone.origin().to_ascii_lower());
    // The stub layer wraps the server's chain and every client route; the longest suffix wins.
    let stub = cfg
        .stub_zones
        .iter()
        .filter_map(|zone| {
            Some((
                onetdns_proto::Name::from_str(zone.suffix.trim()).ok()?,
                zone,
            ))
        })
        .filter(|(suffix, _)| name.ends_with_ignore_case(suffix))
        .max_by_key(|(suffix, _)| suffix.num_labels())
        .map(|(_, zone)| zone);
    // Picked as `ClientRoutes` picks them: the first profile the client matches, if it has any.
    let routing = cfg.routing_clients();
    let profile_upstreams = onetdns_core::ClientIndex::new(
        routing
            .iter()
            .map(|profile| (profile.ids.as_slice(), profile.matched_ids())),
    )
    .first(&ci)
    .map(|at| &routing[at].upstreams)
    .filter(|upstreams| !upstreams.is_empty());
    // The dynamic record layer wraps the authority and stub layers; which addresses it answers
    // depends on health checks, so the preview does not name them.
    let qname_key = name.canonical_key();
    let qtype_text = onetdns_proto::RecordType(qtype).text();
    let dynamic = cfg.dynamic_records.iter().any(|record| {
        record.qtype == *qtype_text
            && onetdns_config::configured_name_key(&record.name).as_deref() == Some(&qname_key[..])
    });
    let (route, resolution) = match decision.as_str() {
        "allow" | "continue" if dynamic => {
            ("dynamic_record", "answered by dynamic record".to_string())
        }
        "allow" | "continue" => match (&authority, stub, profile_upstreams) {
            (Some(origin), _, _) => ("authority", format!("local authoritative zone {origin}")),
            (None, Some(zone), _) => (
                "stub_zone",
                format!(
                    "forward to [{}] for stub zone {}",
                    zone.servers.join(", "),
                    zone.suffix
                ),
            ),
            (None, None, Some(upstreams)) => (
                "client_route",
                format!("forward to [{}]", upstreams.join(", ")),
            ),
            (None, None, None) => (
                backend,
                match cfg.backend {
                    BackendKind::Recurse => "recursive root resolution".to_string(),
                    BackendKind::Split => "split (forward/recurse by zone)".to_string(),
                    BackendKind::Forward => {
                        let upstreams: Vec<String> = cfg
                            .upstreams
                            .iter()
                            .map(|ip| ip.to_string())
                            .chain(cfg.upstream_urls.iter().cloned())
                            .collect();
                        format!("forward to [{}]", upstreams.join(", "))
                    }
                },
            ),
        },
        "rewrite" => ("rewrite", "answered by rewrite rule".to_string()),
        d if d.starts_with("rewrite:") => ("rewrite", "answered by policy rewrite".to_string()),
        "refuse" => ("refused", "refused before resolution".to_string()),
        _ if dropped => (
            "blocked",
            "dropped before resolution without a response".to_string(),
        ),
        _ => ("blocked", "blocked before resolution".to_string()),
    };
    let ss = safe_search
        .map(|b| b.to_string())
        .unwrap_or_else(|| "null".to_string());
    let cid = client_id
        .as_deref()
        .map(esc)
        .unwrap_or_else(|| "null".to_string());

    format!(
        "{{\"client\":{},\"client_id\":{cid},\"transport\":{transport},\"qname\":{qn},\"qtype\":{qt},\
\"decision\":{},\"rcode\":{},\
\"policy\":{},\"filter\":{},\"filter_stage\":{},\"filter_matched\":{matched_json},\
\"filter_list\":{list_json},\"client_safe_search\":{ss},\"matched\":[{matched_arr}],\
\"backend\":{},\"route\":{},\"dnssec\":{dnssec},\"resolution\":{},\
\"note\":{}}}",
        esc(&client.to_string()),
        esc(&decision),
        esc(&rcode),
        esc(&pol),
        esc(flt),
        esc(stage),
        esc(backend),
        esc(route),
        esc(&resolution),
        esc("This is a preview; the cache, upstream DNS servers, and DNSSEC validation were not consulted"),
        transport = esc(ci.transport.name()),
        qn = esc(&qname),
        qt = esc(&onetdns_proto::RecordType(qtype).text()),
        matched_arr = stages.join(","),
        dnssec = cfg.dnssec_validation_active(),
    )
}

/// What the query path does with a question, and the steps that decided it.
struct Decided {
    decision: String,
    rcode: String,
    dropped: bool,
    stages: Vec<String>,
}

impl Decided {
    /// The policy decides first; the filter decides what the policy passes on.
    fn by(
        pol: &str,
        exp: &onetdns_core::FilterExplanation,
        default_block: onetdns_core::BlockResponse,
        qtype: u16,
    ) -> Self {
        use onetdns_core::FilterVerdict;
        let esc = onetdns_core::json::escape;
        let decision = match (pol, &exp.verdict) {
            ("continue", FilterVerdict::Allow) => "allow",
            ("continue", FilterVerdict::Block(_) | FilterVerdict::Drop) => "block",
            ("continue", FilterVerdict::Rewrite(_)) => "rewrite",
            (pol, _) => pol,
        }
        .to_string();
        // A policy action skips the filter, so a dropped query only comes from one the policy
        // passed on.
        let dropped = pol == "continue" && matches!(exp.verdict, FilterVerdict::Drop);
        let rcode = match (&exp.verdict, decision.as_str()) {
            (_, "refuse") => "REFUSED".to_string(),
            _ if dropped => "DROPPED".to_string(),
            (verdict, "block") => {
                // A policy block answers with the configured `block_response`, as the query path
                // does.
                let response = match verdict {
                    FilterVerdict::Block(response) if pol == "continue" => *response,
                    _ => default_block,
                };
                native::rcode_str(native::block_rcode(
                    &response,
                    onetdns_proto::RecordType(qtype),
                ))
                .into_owned()
            }
            _ => "NOERROR".to_string(),
        };
        let mut stages = Vec::new();
        if pol != "continue" {
            stages.push(format!("{{\"stage\":\"policy\",\"action\":{}}}", esc(pol)));
        }
        let rule = exp.matched.as_deref().map_or("null".to_string(), esc);
        stages.push(format!(
            "{{\"stage\":{},\"rule\":{rule}}}",
            esc(&format!("filter:{}", exp.stage.as_str()))
        ));
        Self {
            decision,
            rcode,
            dropped,
            stages,
        }
    }
}

/// Falling back to A for an unknown name would explain a different type without an error, so it is
/// a format error, like a bad qname. None when unreadable.
fn requested_qtype(text: &str) -> Option<u16> {
    qtype_numbers(&[text.to_string()]).first().copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_config::Config;
    use onetdns_core::test_scratch::ScratchDir;

    #[test]
    /// The block rcode follows the configured block mode, and a name in a local zone is answered by
    /// the zone, not forwarded; an explanation that differs would contradict the real response on
    /// the same screen.
    fn explain_matches_block_response_and_local_zone() {
        let scratch = ScratchDir::new();
        let policy =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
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
        let policy =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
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
        let policy =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
        let filter = onetdns_filter::SharedFilter::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            onetdns_core::BlockResponse::NxDomain,
        ));
        let cfg =
            Config::from_toml_str("upstreams = [\"192.0.2.1\"]\nblock_aaaa = true\n").unwrap();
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
        let policy =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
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
                &format!(
                    "{{\"qname\":\"{qname}\",\"qtype\":\"{qtype}\",\"client\":\"192.0.2.1\"}}"
                ),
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

        let open =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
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
        let filter = onetdns_filter::SharedFilter::from_pointee(
            onetdns_filter::BlockEngine::empty(onetdns_core::BlockResponse::NxDomain),
        );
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
        let policy =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
        let filter = onetdns_filter::SharedFilter::from_pointee(
            onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain)
                .with_clients(vec![onetdns_filter::ClientPolicy::with_options(
                    vec![],
                    vec!["Kid".to_string(), "AA-BB-CC-DD-EE-0F".to_string()],
                    vec![],
                    &["tracker.example".to_string()],
                    &[],
                    false,
                    None,
                )]),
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
        let policy =
            onetdns_policy::PolicyEngine::new(onetdns_policy::RuleEngine::new(vec![]), vec![]);
        let filter = onetdns_filter::SharedFilter::from_pointee(
            onetdns_filter::BlockEngine::empty(onetdns_core::BlockResponse::NxDomain),
        );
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
        let policy = onetdns_policy::PolicyEngine::new(
            onetdns_policy::RuleEngine::new(vec![]),
            vec![plugin],
        );
        let filter = onetdns_filter::SharedFilter::from_pointee(
            onetdns_filter::BlockEngine::empty(onetdns_core::BlockResponse::NxDomain),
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
}
