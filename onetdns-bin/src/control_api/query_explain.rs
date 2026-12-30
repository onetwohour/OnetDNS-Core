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

    let eng = filter.load();
    let exp = eng.explain(&name, onetdns_proto::RecordType(qtype), &ci);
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
    let list_json = exp.source.map_or_else(|| "null".to_string(), esc);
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
        exp: &onetdns_core::FilterExplanation<'_>,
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
#[path = "../../tests/unit/control_api/query_explain.rs"]
mod tests;
