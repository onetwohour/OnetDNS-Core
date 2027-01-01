use std::sync::atomic::Ordering;

use onetdns_control::controls::Runtime;
use onetdns_core::ChangeError;

use super::query_explain::{backend_label, explain_query, simulate_policy};
use super::subscriptions::error_response;
use super::*;
use crate::cluster::{
    change_voters, peer_cluster_status_json, propose_config_patch, raft_handle,
    standalone_cluster_status_json, with_raft_identity,
};

impl Runtime for ControlDeps {
    fn cache_flush(&self) -> String {
        let n = self.cache_slot.clear();
        onetdns_core::info!(
            event = "cache.flushed",
            flushed = n,
            "Cleared the response cache"
        );
        format!("{{\"flushed\":{n}}}")
    }

    fn policy_simulate(&self, body: &str) -> String {
        simulate_policy(&self.policy_engine.load(), &self.filters.filter, body)
    }

    fn resolve_probe(&self, body: &str) -> Result<String, String> {
        let handler = self
            .query_handler
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or("This server is not answering queries right now")?;
        resolve_probe(&handler, &self.runtime_cfg.load().listen, body)
    }

    fn explain(&self, body: &str) -> String {
        explain_query(
            &self.policy_engine.load(),
            &self.filters.filter,
            &self.runtime_cfg.load(),
            &self.zones.store.load(),
            body,
        )
    }

    fn cluster_status(&self) -> String {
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

    fn listeners_status(&self) -> String {
        let listeners = self.listeners.open_addresses();
        let listeners = array(&listeners, |open, out| {
            write!(
                out,
                "{{\"protocol\":{},\"configured\":{},\"bound\":{},\"state\":\"listening\"}}",
                escape(open.transport.name()),
                escape(open.configured),
                escape(open.bound)
            )
        });
        listeners.to_string()
    }

    fn jobs_list(&self) -> String {
        self.jobs.list_json()
    }

    fn job_get(&self, id: u64) -> Result<String, String> {
        self.jobs
            .get_json(id)
            .ok_or_else(|| format!("Job not found: {id}"))
    }

    fn plugins_metrics(&self) -> String {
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
                    m.latency_ns_total / 1_000
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    fn cluster_propose(&self, body: &str) -> Result<String, String> {
        propose_config_patch(body).map(agreed)
    }

    fn cluster_voters(&self, body: &str) -> Result<String, ChangeError> {
        change_voters(body).map(agreed)
    }

    fn metrics_extra(&self, out: &mut dyn Write) -> fmt::Result {
        let failures = onetdns_runtime::observe::snapshot();
        if !failures.is_empty() {
            out.write_str(
                "# TYPE onetdns_transport_errors_total counter\n# HELP onetdns_transport_errors_total Total handling failures by transport stage\n",
            )?;
        }
        for (transport, stage, count) in failures {
            writeln!(
                out,
                "onetdns_transport_errors_total{{transport=\"{transport}\",stage=\"{stage}\"}} {count}"
            )?;
        }
        let bogus = onetdns_resolver::DNSSEC_BOGUS_TOTAL.load(Ordering::Relaxed)
            + onetdns_recurse::validation_bogus_total();
        let (batches, datagrams) = onetdns_runtime::recv_batch_counters();
        for (name, help, count) in [
            (
                "onetdns_dnssec_bogus_total",
                "Responses blocked because DNSSEC validation failed",
                bogus,
            ),
            (
                "onetdns_udp_recv_batches_total",
                "UDP batch receive calls",
                batches,
            ),
            (
                "onetdns_udp_recv_datagrams_total",
                "Datagrams returned by those calls",
                datagrams,
            ),
        ] {
            if count > 0 {
                write!(
                    out,
                    "# TYPE {name} counter\n# HELP {name} {help}\n{name} {count}\n"
                )?;
            }
        }
        Ok(())
    }

    /// A successor may already have read the config, so changes wait for the handoff to end.
    fn cluster_write(
        &self,
        method: &str,
        path: &str,
        body: &str,
        dispatch: &mut dyn FnMut() -> ApiResponse,
    ) -> ApiResponse {
        if crate::supervisor::handing_over() {
            return error_response(
                "409 Conflict",
                "OnetDNS is switching to the new version. Try again in a moment",
            );
        }
        cluster_routed_write(method, path, body, dispatch)
    }
}

fn agreed(index: u64) -> String {
    format!("{{\"committed\":true,\"applied\":true,\"index\":{index}}}")
}

/// In process: what intercepts port 53, such as a VPN, also takes queries to itself.
fn resolve_probe(
    handler: &onetdns_server::NativeServer,
    listeners: &[SocketAddr],
    body: &str,
) -> Result<String, String> {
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
    // A query this host sends to its own address arrives from that address.
    let ctx = onetdns_runtime::RequestCtx {
        src: SocketAddr::new(target.ip(), 0),
        transport: onetdns_runtime::Transport::Do53Tcp,
        raw: Some(&wire),
        auth_identity: None,
    };
    let started = std::time::Instant::now();
    let response = handler
        .ask(&request, &ctx)
        .map_err(|error| format!("Could not ask this server: {error}"))?
        .ok_or("This server dropped the query without answering")?;
    let elapsed_ms = started.elapsed().as_millis();

    let write_record = |record: &onetdns_proto::Record, out: &mut fmt::Formatter<'_>| {
        write!(
            out,
            "{{\"name\":{},\"type\":{},\"ttl\":{},\"data\":{}}}",
            escape(record.name.to_string()),
            escape(record.rtype.text()),
            record.ttl,
            escape(onetdns_authority::rdata_text(
                &record.on_wire(&mut Vec::new())
            ))
        )
    };
    Ok(format!(
        "{{\"qname\":{},\"qtype\":{},\"client\":{},\"transport\":{},\"rcode\":{},\"authentic_data\":{},\"truncated\":{},\"elapsed_ms\":{},\"server\":{},\"answers\":{},\"authorities\":{}}}",
        escape(qname),
        escape(&qtype_text),
        escape(ctx.src.ip()),
        escape(onetdns_core::Transport::Do53Tcp.name()),
        escape(onetdns_server::rcode_str(onetdns_proto::ResponseCode(
            response.header.rcode
        ))),
        response.header.authentic_data,
        response.header.truncated,
        elapsed_ms,
        escape(target),
        array(&response.answers, write_record),
        array(&response.authorities, write_record)
    ))
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/runtime.rs"]
mod tests;
