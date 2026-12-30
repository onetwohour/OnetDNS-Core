//! Management API handlers that read and act on the running server.

use super::query_explain::{backend_label, explain_query, simulate_policy};
use super::*;
use crate::cluster::{
    peer_cluster_status_json, propose_config_patch, raft_handle, standalone_cluster_status_json,
    with_raft_identity,
};
use std::sync::atomic::Ordering;

impl ControlDeps {
    pub(super) fn cache_flush(&self) -> String {
        let n = self.cache_slot.clear();
        onetdns_core::info!(
            event = "cache.flushed",
            flushed = n,
            "Cleared the response cache"
        );
        format!("{{\"flushed\":{n}}}")
    }

    pub(super) fn policy_simulate(&self, body: &str) -> String {
        simulate_policy(&self.policy_engine.load(), &self.filters.filter, body)
    }

    pub(super) fn resolve_probe(&self, body: &str) -> Result<String, String> {
        let handler = self
            .query_handler
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or("This server is not answering queries right now")?;
        resolve_probe(&handler, &self.runtime_cfg.load().listen, body)
    }

    pub(super) fn explain(&self, body: &str) -> String {
        explain_query(
            &self.policy_engine.load(),
            &self.filters.filter,
            &self.runtime_cfg.load(),
            &self.zones.store.load(),
            body,
        )
    }

    pub(super) fn cluster_status(&self) -> String {
        let current = self.runtime_cfg.load();
        let backend = backend_label(current.backend);
        let peers = &current.cluster_peers;
        let listeners = current.listen.len();
        let status = match raft_handle() {
            Some(h) => h.status_json(backend, listeners),
            None if peers.is_empty() => standalone_cluster_status_json(backend, listeners),
            None => peer_cluster_status_json(peers, backend, listeners, &self.blocklist_resolver),
        };
        with_raft_identity(&status, &current)
    }

    pub(super) fn listeners_status(&self) -> String {
        use onetdns_core::MutexExt;
        let esc = onetdns_core::json::escape;
        let items: Vec<String> = self
            .listener_reg
            .lock_recover()
            .iter()
            .map(|(proto, configured, bound)| {
                format!(
                    "{{\"protocol\":{},\"configured\":{},\"bound\":{},\"state\":\"listening\"}}",
                    esc(proto),
                    esc(configured),
                    esc(bound)
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub(super) fn jobs_list(&self) -> String {
        self.jobs.list_json()
    }

    pub(super) fn job_get(&self, id: u64) -> Result<String, String> {
        self.jobs
            .get_json(id)
            .ok_or_else(|| format!("Job not found: {id}"))
    }

    pub(super) fn plugins_metrics(&self) -> String {
        let items: Vec<String> = self
            .policy_engine
            .load()
            .plugin_metrics()
            .into_iter()
            .map(|(name, m)| {
                format!(
                    "{{\"name\":{},\"eval\":{},\"error\":{},\"timeout\":{},\"block\":{},\"latency_us\":{}}}",
                    onetdns_core::json::escape(&name),
                    m.eval_total,
                    m.error_total,
                    m.timeout_total,
                    m.block_total,
                    m.latency_us_total
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}

pub(super) fn cluster_propose(body: &str) -> Result<String, String> {
    let idx = propose_config_patch(body)?;
    Ok(format!(
        "{{\"committed\":true,\"applied\":true,\"index\":{idx}}}"
    ))
}

/// Metrics the data path keeps outside the control plane's counters.
pub(super) fn metrics_extra() -> String {
    let mut s = String::new();
    let failures = observe::snapshot();
    if !failures.is_empty() {
        s.push_str(
            "# TYPE onetdns_transport_errors_total counter\n# HELP onetdns_transport_errors_total Total handling failures by transport stage\n",
        );
        for (transport, stage, count) in failures {
            s.push_str(&format!(
                "onetdns_transport_errors_total{{transport=\"{transport}\",stage=\"{stage}\"}} {count}\n"
            ));
        }
    }

    let bogus = native::DNSSEC_BOGUS_TOTAL.load(Ordering::Relaxed)
        + onetdns_recurse::validation_bogus_total();
    if bogus > 0 {
        s.push_str(
            "# TYPE onetdns_dnssec_bogus_total counter\n# HELP onetdns_dnssec_bogus_total Responses blocked because DNSSEC validation failed\n",
        );
        s.push_str(&format!("onetdns_dnssec_bogus_total {bogus}\n"));
    }

    let (batches, datagrams) = onetdns_runtime::recv_batch_counters();
    if batches > 0 {
        s.push_str(
            "# TYPE onetdns_udp_recv_batches_total counter\n# HELP onetdns_udp_recv_batches_total UDP batch receive calls\n",
        );
        s.push_str(&format!("onetdns_udp_recv_batches_total {batches}\n"));
        s.push_str(
            "# TYPE onetdns_udp_recv_datagrams_total counter\n# HELP onetdns_udp_recv_datagrams_total Datagrams returned by those calls\n",
        );
        s.push_str(&format!("onetdns_udp_recv_datagrams_total {datagrams}\n"));
    }

    let dropped = onetdns_runtime::fallbacks_dropped();
    if dropped > 0 {
        s.push_str(
            "# TYPE onetdns_udp_fallbacks_dropped_total counter\n# HELP onetdns_udp_fallbacks_dropped_total UDP queries dropped because the queue they waited in, for a free worker or for room in a lane, was full, or because they still waited when the drain budget at shutdown ran out\n",
        );
        s.push_str(&format!("onetdns_udp_fallbacks_dropped_total {dropped}\n"));
    }

    let dropped = onetdns_dnscrypt::server::dropped();
    if dropped > 0 {
        s.push_str(
            "# TYPE onetdns_dnscrypt_dropped_total counter\n# HELP onetdns_dnscrypt_dropped_total DNSCrypt UDP queries dropped because every spare of their reader was busy and its queue was full, or still waited once the drain budget at shutdown ran out\n",
        );
        s.push_str(&format!("onetdns_dnscrypt_dropped_total {dropped}\n"));
    }

    let mut drops = onetdns_runtime::stream::TcpDrop::ALL
        .iter()
        .map(|reason| (reason.name(), reason.count()))
        .filter(|(_, count)| *count > 0)
        .peekable();
    if drops.peek().is_some() {
        s.push_str(
            "# TYPE onetdns_tcp_dropped_total counter\n# HELP onetdns_tcp_dropped_total TCP connections closed right after accept, by reason\n",
        );
        for (reason, count) in drops {
            s.push_str(&format!(
                "onetdns_tcp_dropped_total{{reason=\"{reason}\"}} {count}\n"
            ));
        }
    }
    s
}

/// Runs one query through this server's query handler, so the answer passes access control,
/// filters, cache and backends as a client of the first plain listen address would get it, or a
/// loopback client when there is none; explain only describes the decision. It stays in process because software that intercepts
/// port 53, such as a VPN, also catches this server's queries to itself. Returns JSON with the
/// rcode and answers, or an error message.
fn resolve_probe(
    handler: &native::NativeServer,
    listeners: &[SocketAddr],
    body: &str,
) -> Result<String, String> {
    let esc = onetdns_core::json::escape;
    let j = onetdns_core::json::parse(body)
        .map_err(|error| format!("Invalid JSON request body: {error}"))?;
    let qname = j
        .get("qname")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or("`qname` must contain the domain to look up")?;
    let name = onetdns_proto::Name::from_str(qname)
        .map_err(|_| format!("Invalid domain name: {qname}"))?;
    let qtype_text = j
        .get("qtype")
        .and_then(|v| v.as_str())
        .unwrap_or("A")
        .to_string();
    let qtype = onetdns_proto::RecordType(
        *qtype_numbers(&[qtype_text.clone()])
            .first()
            .ok_or("Unknown query type")?,
    );

    // 0.0.0.0 and :: mean every address; a local client reaches them through loopback.
    let target = match listeners.first() {
        Some(addr) => match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.port())
            }
            _ => *addr,
        },
        None => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
    };

    let request = onetdns_proto::Message::query(
        u16::from_be_bytes(onetdns_core::ephemeral_random_array::<2>()),
        name,
        qtype,
    );
    let wire = request
        .try_encode()
        .map_err(|_| "Could not encode the query".to_string())?;
    // A query this host sends to its own address arrives from that address. A stream transport
    // never truncates the answer.
    let ctx = onetdns_runtime::RequestCtx {
        src: SocketAddr::new(target.ip(), 0),
        transport: onetdns_runtime::Transport::Do53Tcp,
        raw: Some(&wire),
        auth_identity: None,
    };
    let started = std::time::Instant::now();
    let response = onetdns_runtime::Handler::handle(handler, &request, &ctx)
        .ok_or("This server dropped the query without answering")?;
    let elapsed_ms = started.elapsed().as_millis();

    let record_json = |record: &onetdns_proto::Record| {
        format!(
            "{{\"name\":{},\"type\":{},\"ttl\":{},\"data\":{}}}",
            esc(&record.name.to_string()),
            esc(&record.rtype.text()),
            record.ttl,
            esc(&onetdns_authority::rdata_text(&record.rdata))
        )
    };
    let answers: Vec<String> = response.answers.iter().map(record_json).collect();
    let authorities: Vec<String> = response.authorities.iter().map(record_json).collect();
    Ok(format!(
        "{{\"qname\":{},\"qtype\":{},\"client\":{},\"transport\":{},\"rcode\":{},\"authentic_data\":{},\"truncated\":{},\"elapsed_ms\":{},\"server\":{},\"answers\":[{}],\"authorities\":[{}]}}",
        esc(qname),
        esc(&qtype_text),
        esc(&ctx.src.ip().to_string()),
        esc(onetdns_core::Transport::Do53Tcp.name()),
        esc(&native::rcode_str(onetdns_proto::ResponseCode(
            response.header.rcode
        ))),
        response.header.authentic_data,
        response.header.truncated,
        elapsed_ms,
        esc(&target.to_string()),
        answers.join(","),
        authorities.join(",")
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/runtime.rs"]
mod tests;
