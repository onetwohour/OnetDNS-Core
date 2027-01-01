use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::time::SystemTime;

use onetdns_authority::ZoneStore;
use onetdns_config::{BackendKind, Config, StubZone};
use onetdns_core::json::{self, escape, nullable, Json};
use onetdns_core::{
    canonical_client_id, BlockResponse, ClientId, ClientIndex, ClientInfo, FilterExplanation,
    FilterVerdict, SnapshotCell, Transport,
};
use onetdns_filter::BlockEngine;
use onetdns_policy::{Action, PolicyEngine, PolicyInput, QueryTransport};
use onetdns_proto::{Name, RecordType};

use crate::native::{self, config::qtype_numbers};
use crate::os::localtime;

pub(crate) fn simulate_policy(
    policy: &PolicyEngine,
    filter: &SnapshotCell<BlockEngine>,
    body: &str,
) -> String {
    let asked = match Asked::read(body) {
        Ok(asked) => asked,
        Err(refusal) => return refused(refusal),
    };
    let engine = filter.load();
    let judged = Judged {
        policy: asked.policy(policy),
        filter: engine.explain(&asked.name, asked.qtype, &asked.client()),
    };
    format!("{{{judged},\"decision\":{}}}", escape(judged.decision()))
}

pub(crate) fn explain_query(
    policy: &PolicyEngine,
    filter: &SnapshotCell<BlockEngine>,
    cfg: &Config,
    zones: &ZoneStore,
    body: &str,
) -> String {
    let asked = match Asked::read(body) {
        Ok(asked) => asked,
        Err(refusal) => return refused(refusal),
    };
    let engine = filter.load();
    let client = engine.client(asked.client());
    let judged = Judged {
        policy: asked.policy(policy),
        filter: client.explain(&asked.name, asked.qtype),
    };
    let aaaa_off = cfg.block_aaaa && asked.qtype == RecordType::AAAA;
    let (decision, rcode, stages) = if aaaa_off {
        let stage = "{\"stage\":\"block_aaaa\"}".to_string();
        ("block", Cow::Borrowed("NOERROR"), stage)
    } else {
        let rcode = judged.rcode(engine.default_block(), asked.qtype);
        (judged.decision(), rcode, judged.stages())
    };
    let (route, resolution) = match decision {
        "allow" => route(cfg, zones, &asked),
        "rewrite" => ("rewrite", "answered by rewrite rule".to_string()),
        "refuse" => ("refused", "refused before resolution".to_string()),
        "block" if !aaaa_off && judged.dropped() => (
            "blocked",
            "dropped before resolution without a response".to_string(),
        ),
        "block" => ("blocked", "blocked before resolution".to_string()),
        _ => ("rewrite", "answered by policy rewrite".to_string()),
    };
    format!(
        "{{\"client\":{},\"client_id\":{},\"transport\":{},\"qname\":{},\"qtype\":{},\
\"decision\":{},\"rcode\":{},{judged},\"client_safe_search\":{},\"matched\":[{stages}],\
\"backend\":{},\"route\":{},\"dnssec\":{},\"resolution\":{},\"note\":{}}}",
        escape(asked.address),
        nullable(asked.id.as_deref().map(escape)),
        escape(Transport::Do53Udp.name()),
        escape(&asked.qname),
        escape(asked.qtype.text()),
        escape(decision),
        escape(rcode),
        nullable(client.safe_search()),
        escape(backend_label(cfg.backend)),
        escape(route),
        cfg.dnssec_validation_active(),
        escape(resolution),
        escape("This is a preview; the cache, upstream DNS servers, and DNSSEC validation were not consulted"),
    )
}

pub(crate) fn backend_label(kind: BackendKind) -> &'static str {
    match kind {
        BackendKind::Recurse => "recurse",
        BackendKind::Forward => "forward",
        BackendKind::Split => "split",
    }
}

fn refused(refusal: &str) -> String {
    format!("{{\"error\":{}}}", escape(refusal))
}

struct Asked {
    address: IpAddr,
    id: Option<String>,
    qname: String,
    name: Name,
    qtype: RecordType,
}

impl Asked {
    fn read(body: &str) -> Result<Self, &'static str> {
        let body = json::parse(body).unwrap_or(Json::Null);
        let text = |key| body.get(key).and_then(Json::as_str);
        let address = text("client").unwrap_or("127.0.0.1").parse();
        let address = address.map_err(|_| "client is malformed")?;
        let qname = text("qname").unwrap_or_default();
        if qname.is_empty() {
            return Err("qname is required");
        }
        let qtype = requested_qtype(text("qtype").unwrap_or("A")).ok_or("qtype is malformed")?;
        Ok(Self {
            address,
            id: text("client_id").map(canonical_client_id),
            qname: qname.to_string(),
            name: Name::from_str(qname).map_err(|_| "qname is malformed")?,
            qtype: RecordType(qtype),
        })
    }

    fn client(&self) -> ClientInfo<'_> {
        ClientInfo {
            source_ip: self.address,
            client_id: self.id.as_deref().map(ClientId::from),
            transport: Transport::Do53Udp,
            authenticated: false,
        }
    }

    fn policy(&self, engine: &PolicyEngine) -> Cow<'static, str> {
        let now = SystemTime::now();
        let action = engine.evaluate(&PolicyInput {
            client: self.address,
            qname: &self.name,
            qtype: self.qtype.0,
            unix_time: localtime::unix_seconds(now),
            local_minute_of_week: localtime::local_minute_of_week(now),
            transport: QueryTransport::Do53Udp,
            client_id: self.id.as_deref(),
            authenticated: false,
        });
        match action {
            Action::Continue => "continue".into(),
            Action::Allow => "allow".into(),
            Action::Block => "block".into(),
            Action::Refuse => "refuse".into(),
            Action::Rewrite(address) => format!("rewrite:{address}").into(),
        }
    }
}

/// Falling back to A would explain a type nobody asked about.
fn requested_qtype(text: &str) -> Option<u16> {
    qtype_numbers(&[text.to_string()]).first().copied()
}

struct Judged<'a> {
    policy: Cow<'static, str>,
    filter: FilterExplanation<'a>,
}

impl Judged<'_> {
    fn filtered(&self) -> &'static str {
        match self.filter.verdict {
            FilterVerdict::Allow => "allow",
            FilterVerdict::Block(_) | FilterVerdict::Drop => "block",
            FilterVerdict::Rewrite(_) => "rewrite",
        }
    }

    fn passed_policy(&self) -> bool {
        self.policy == "continue"
    }

    fn decision(&self) -> &str {
        if self.passed_policy() {
            self.filtered()
        } else {
            &self.policy
        }
    }

    fn dropped(&self) -> bool {
        self.passed_policy() && matches!(self.filter.verdict, FilterVerdict::Drop)
    }

    fn rcode(&self, default_block: BlockResponse, qtype: RecordType) -> Cow<'static, str> {
        match self.decision() {
            "refuse" => "REFUSED".into(),
            "block" if self.dropped() => "DROPPED".into(),
            "block" => {
                let response = match self.filter.verdict {
                    FilterVerdict::Block(response) if self.passed_policy() => response,
                    _ => default_block,
                };
                native::rcode_str(native::block_rcode(&response, qtype))
            }
            _ => "NOERROR".into(),
        }
    }

    fn stages(&self) -> String {
        let filter = format!(
            "{{\"stage\":{},\"rule\":{}}}",
            escape(format_args!("filter:{}", self.filter.stage.as_str())),
            nullable(self.filter.matched.as_deref().map(escape)),
        );
        if self.passed_policy() {
            return filter;
        }
        let policy = escape(&self.policy);
        format!("{{\"stage\":\"policy\",\"action\":{policy}}},{filter}")
    }
}

impl fmt::Display for Judged<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "\"policy\":{},\"filter\":{},\"filter_stage\":{},\"filter_matched\":{},\"filter_list\":{}",
            escape(&self.policy),
            escape(self.filtered()),
            escape(self.filter.stage.as_str()),
            nullable(self.filter.matched.as_deref().map(escape)),
            nullable(self.filter.source.map(escape)),
        )
    }
}

/// In the order `Chains` answers.
fn route(cfg: &Config, zones: &ZoneStore, asked: &Asked) -> (&'static str, String) {
    if is_dynamic(cfg, asked) {
        return ("dynamic_record", "answered by dynamic record".to_string());
    }
    if cfg.has_zone_sources() {
        if let Some(zone) = zones.zone_answering(&asked.name, asked.qtype) {
            let origin = zone.origin().to_ascii_lower();
            return ("authority", format!("local authoritative zone {origin}"));
        }
    }
    let forward = |servers: &[String]| format!("forward to [{}]", servers.join(", "));
    if let Some(zone) = stub_zone(cfg, &asked.name) {
        let servers = forward(&zone.servers);
        return (
            "stub_zone",
            format!("{servers} for stub zone {}", zone.suffix),
        );
    }
    if let Some(upstreams) = client_upstreams(cfg, &asked.client()) {
        return ("client_route", forward(upstreams));
    }
    let resolution = match cfg.backend {
        BackendKind::Recurse => "recursive root resolution".to_string(),
        BackendKind::Split => "split (forward/recurse by zone)".to_string(),
        BackendKind::Forward => {
            let addresses = cfg.upstreams.iter().map(IpAddr::to_string);
            let upstreams: Vec<_> = addresses.chain(cfg.upstream_urls.iter().cloned()).collect();
            forward(&upstreams)
        }
    };
    (backend_label(cfg.backend), resolution)
}

/// Which addresses it answers depends on health checks.
fn is_dynamic(cfg: &Config, asked: &Asked) -> bool {
    let (name, qtype) = (asked.name.canonical_key(), asked.qtype.text());
    cfg.dynamic_records.iter().any(|record| {
        record.qtype == *qtype
            && onetdns_config::configured_name_key(&record.name).as_deref() == Some(&name[..])
    })
}

fn stub_zone<'a>(cfg: &'a Config, name: &Name) -> Option<&'a StubZone> {
    let zones = cfg.stub_zones.iter().filter_map(|zone| {
        let suffix = Name::from_str(zone.suffix.trim()).ok()?;
        let holds = name.ends_with_ignore_case(&suffix);
        holds.then(|| (suffix.num_labels(), zone))
    });
    zones
        .max_by_key(|(labels, _)| *labels)
        .map(|(_, zone)| zone)
}

fn client_upstreams<'a>(cfg: &'a Config, client: &ClientInfo) -> Option<&'a [String]> {
    let clients = cfg.routing_clients();
    let ids = clients
        .iter()
        .map(|each| (each.ids.as_slice(), each.matched_ids()));
    let upstreams = &clients[ClientIndex::new(ids).first(client)?].upstreams;
    (!upstreams.is_empty()).then_some(upstreams)
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/query_explain.rs"]
mod tests;
