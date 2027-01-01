use std::fmt::{self, Write};

use onetdns_core::memory::Share;

use super::body::Writing;
use super::stats::{
    metrics_json, metrics_text, recent_json, stats_history_json, stats_json, top_json,
};
use crate::api::answer::{json_error, lookup_resp, ok_json, result_resp, Answer};
use crate::api::halt::unpayable;
use crate::api::request::Request;
use crate::metrics::GraphRange;
use crate::querylog::LogQuery;

pub(super) fn read(r: &Request) -> Option<Answer> {
    if r.method != "GET" {
        return None;
    }
    monitoring(r)
        .or_else(|| settings(r))
        .or_else(|| filtering(r))
        .or_else(|| resolution(r))
        .or_else(|| system(r))
}

fn monitoring(r: &Request) -> Option<Answer> {
    let (st, controls) = (r.st, &r.st.controls);
    if let Some(range) = r.path.strip_prefix("/v1/stats/history/") {
        return Some(match range.parse().ok().and_then(GraphRange::of) {
            Some(range) => written(r, |out| stats_history_json(st, range, out)),
            None => json_error("400 Bad Request", "Unsupported stats range").into(),
        });
    }
    if let Some(id) = r.path.strip_prefix("/v1/jobs/") {
        return job(r, id);
    }
    Some(match r.path {
        "/v1/stats" => written(r, |out| stats_json(st, out)),
        "/v1/metrics" => written(r, |out| metrics_json(st, out)),
        "/metrics" => Answer {
            ctype: "text/plain; version=0.0.4",
            ..written(r, |out| metrics_text(st, out))
        },
        "/v1/queries" => written(r, |out| recent_json(st, out)),
        "/v1/querylog/search" => search(r),
        "/v1/top" => written(r, |out| top_json(st, out)),
        "/v1/audit" => written(r, |out| st.audit.write_json(out)),
        "/v1/plugins" => ok(controls.plugins_metrics()),
        "/v1/listeners" => ok(controls.listeners_status()),
        "/v1/jobs" => ok(controls.jobs_list()),
        _ => return None,
    })
}

fn job(r: &Request, id: &str) -> Option<Answer> {
    if matches!(id, "" | "refresh") {
        return None;
    }
    Some(match id.parse() {
        Ok(id) => lookup_resp(r.st.controls.job_get(id)).into(),
        Err(_) => json_error("400 Bad Request", "Invalid job ID").into(),
    })
}

fn search(r: &Request) -> Answer {
    let st = r.st;
    match LogQuery::from_params(r.query) {
        Ok((query, limit)) => {
            let room = Share::new(st.requests.clone()).room();
            ok_json(st.stats.search_json(&query, limit, room)).into()
        }
        Err(error) => json_error("400 Bad Request", &error).into(),
    }
}

fn settings(r: &Request) -> Option<Answer> {
    let controls = &r.st.controls;
    Some(match r.path {
        "/v1/config" => {
            // The tag must come from the text the values were read from.
            let mut body = Writing::new(&r.st.requests);
            let etag = controls.config_desired(&mut body);
            finished(r, body, etag)
        }
        "/v1/config/effective" => written(r, |out| controls.config_effective(out)),
        "/v1/config/status" => ok(controls.config_status()),
        "/v1/config/schema" => written(r, |out| controls.config_schema(out)),
        "/v1/backup" => written(r, |out| controls.export(out)),
        "/v1/tokens" => written(r, |out| controls.tokens_list(out)),
        "/v1/tls" => ok(controls.tls_status()),
        _ => return None,
    })
}

fn filtering(r: &Request) -> Option<Answer> {
    let controls = &r.st.controls;
    Some(match r.path {
        "/v1/filter/report" => ok(controls.filter_report()),
        "/v1/filter/top-rules" => ok(controls.filter_top_rules()),
        "/v1/filter/sources" => written(r, |out| controls.filter_sources(out)),
        "/v1/filter/apply" => ok(controls.filter_apply_status()),
        "/v1/filter/rules" => written(r, |out| controls.filter_rules_list(out)),
        "/v1/filter/subscriptions" => written(r, |out| controls.subscriptions_list(out)),
        "/v1/rewrites" => written(r, |out| controls.rewrites_list(out)),
        "/v1/clients" => written(r, |out| controls.clients_list(out)),
        "/v1/services" => written(r, |out| controls.services_catalog(out)),
        "/v1/access" => written(r, |out| controls.access_list(out)),
        _ => return None,
    })
}

fn resolution(r: &Request) -> Option<Answer> {
    let controls = &r.st.controls;
    if let Some(rest) = r.path.strip_prefix("/v1/zones/") {
        return zone(r, rest);
    }
    Some(match r.path {
        "/v1/upstreams" => written(r, |out| controls.upstreams_list(out)),
        "/v1/upstreams/authority-encryption" => {
            written(r, |out| controls.authority_encryption(out))
        }
        "/v1/zones" => written(r, |out| controls.zones_list(out)),
        _ => return None,
    })
}

fn zone(r: &Request, rest: &str) -> Option<Answer> {
    let controls = &r.st.controls;
    match rest.rsplit_once('/') {
        Some((origin, "dnssec")) if !origin.is_empty() => {
            return Some(lookup_resp(controls.zone_dnssec(origin)).into())
        }
        Some((origin, "records")) if !origin.is_empty() => return None,
        _ if rest.is_empty() => return None,
        _ => {}
    }
    let mut body = Writing::new(&r.st.requests);
    Some(match controls.zone_get(rest, &mut body) {
        Ok(_) => finished(r, body, None),
        Err(error) => json_error("404 Not Found", &error).into(),
    })
}

fn system(r: &Request) -> Option<Answer> {
    let controls = &r.st.controls;
    Some(match r.path {
        "/v1/system/network-adapters" => result_resp(controls.net_adapters()).into(),
        "/v1/system/service" => ok(controls.boot_service_status()),
        "/v1/system/update" => ok(controls.update_status()),
        "/v1/cluster/nodes" => ok(controls.cluster_status()),
        "/v1/dhcp/leases" => written(r, |out| controls.dhcp_leases(out)),
        "/v1/dhcp/static" => written(r, |out| controls.dhcp_static_list(out)),
        _ => return None,
    })
}

fn ok(body: String) -> Answer {
    ok_json(body).into()
}

fn written(r: &Request, write: impl FnOnce(&mut dyn Write) -> fmt::Result) -> Answer {
    let mut body = Writing::new(&r.st.requests);
    let _ = write(&mut body);
    finished(r, body, None)
}

fn finished(r: &Request, body: Writing, etag: Option<String>) -> Answer {
    match body.finish() {
        Ok(body) => Answer {
            etag,
            ..Answer::new("200 OK", "application/json", body)
        },
        Err(len) => unpayable(len, r.st.requests.limit(), r.caller.peer).into(),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/reads.rs"]
mod tests;
