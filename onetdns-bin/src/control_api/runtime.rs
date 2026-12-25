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
        let n = self
            .cache_slot
            .lock_recover()
            .as_ref()
            .map(|c| c.clear())
            .unwrap_or(0);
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

    /// Starts a background job that refreshes the subscribed lists.
    pub(super) fn job_refresh(&self) -> String {
        let Some(id) = self.jobs.create("refresh-lists") else {
            return "{\"error\":\"Too many jobs are running\",\"busy\":true}".to_string();
        };
        let task_jobs = self.jobs.clone();
        let filters = self.filters.clone();
        let stop = self.filters.refresh_stop();
        match std::thread::Builder::new()
            .name(format!("refresh-lists-{id}"))
            .spawn(move || match filters.refresh_url_lists(&stop) {
                Ok((block, allow)) => {
                    task_jobs.finish(id, true, format!("block={block} allow={allow}"))
                }
                Err(error) => task_jobs.finish(id, false, error),
            }) {
            Ok(thread) => {
                track_service_thread(&self.service_threads, thread);
                format!("{{\"id\":{id},\"status\":\"running\"}}")
            }
            Err(error) => {
                let message = format!("Could not start the job thread: {error}");
                self.jobs.finish(id, false, message.clone());
                format!(
                    "{{\"id\":{id},\"status\":\"failed\",\"error\":{}}}",
                    onetdns_core::json::escape(&message)
                )
            }
        }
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
            "# TYPE onetdns_udp_fallbacks_dropped_total counter\n# HELP onetdns_udp_fallbacks_dropped_total UDP queries dropped because the queue to the synchronous path was full, or still waited once the drain budget at shutdown ran out\n",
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

    let mut drops = onetdns_runtime::TcpDrop::ALL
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
        // The root name lowercases to an empty string; show it as a dot.
        let owner = record.name.to_ascii_lower();
        let owner = if owner.is_empty() {
            ".".to_string()
        } else {
            owner
        };
        format!(
            "{{\"name\":{},\"type\":{},\"ttl\":{},\"data\":{}}}",
            esc(&owner),
            esc(&record.rtype.text()),
            record.ttl,
            esc(&native::rdata_brief(&record.rdata))
        )
    };
    let answers: Vec<String> = response.answers.iter().map(record_json).collect();
    let authorities: Vec<String> = response.authorities.iter().map(record_json).collect();
    Ok(format!(
        "{{\"qname\":{},\"qtype\":{},\"rcode\":{},\"authentic_data\":{},\"truncated\":{},\"elapsed_ms\":{},\"server\":{},\"answers\":[{}],\"authorities\":[{}]}}",
        esc(qname),
        esc(&qtype_text),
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
mod tests {
    use super::*;

    use onetdns_filter::SharedFilter;

    /// Blocks `blocked.test` and has no upstream, so every answer comes from the handler itself.
    fn probe_handler(acl: onetdns_security::IpAcl) -> native::NativeServer {
        let engine = onetdns_filter::build_from_str(
            "||blocked.test^\n",
            "",
            onetdns_core::BlockResponse::NxDomain,
        );
        native::NativeServer::new(
            Arc::new(SharedFilter::from_pointee(engine)),
            Arc::new(acl),
            vec![],
            Arc::new(native::NativeBackend::forward(
                onetdns_forward::Forwarder::new(vec![], Duration::from_secs(1)),
            )),
            60,
        )
    }

    fn probe_field(body: &str, key: &str) -> Option<String> {
        let json = onetdns_core::json::parse(body).ok()?;
        json.get(key).and_then(|v| v.as_str()).map(str::to_string)
    }

    #[test]
    /// Nothing listens on the listen address, so only an answer that stays in the process passes.
    fn resolve_probe_answers_without_a_network_round_trip() {
        let idle = onetdns_core::udp::bind(([127, 0, 0, 1], 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let handler = probe_handler(onetdns_security::IpAcl::allow_all());
        let body = resolve_probe(&handler, &[idle], r#"{"qname":"blocked.test"}"#)
            .expect("확인 질의가 실패했습니다");
        assert_eq!(
            probe_field(&body, "rcode").as_deref(),
            Some("NXDOMAIN"),
            "{body}"
        );
        assert_eq!(
            probe_field(&body, "server"),
            Some(idle.to_string()),
            "{body}"
        );
    }

    #[test]
    /// Encrypted-only servers have no plain listener; the query is then asked as from loopback.
    fn resolve_probe_answers_without_a_plain_listener() {
        let handler = probe_handler(onetdns_security::IpAcl::allow_all());
        let body = resolve_probe(&handler, &[], r#"{"qname":"blocked.test"}"#)
            .expect("평문 수신 주소가 없어도 답해야 합니다");
        assert_eq!(
            probe_field(&body, "rcode").as_deref(),
            Some("NXDOMAIN"),
            "{body}"
        );
        assert_eq!(
            probe_field(&body, "server").as_deref(),
            Some("127.0.0.1:53")
        );
    }

    #[test]
    fn resolve_probe_goes_through_access_control() {
        let idle = onetdns_core::udp::bind(([127, 0, 0, 1], 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let refusing = probe_handler(onetdns_security::IpAcl::new(
            vec![],
            vec!["127.0.0.0/8".parse().unwrap()],
            true,
        ));
        let body = resolve_probe(&refusing, &[idle], r#"{"qname":"blocked.test"}"#)
            .expect("거부도 응답이어야 합니다");
        assert_eq!(
            probe_field(&body, "rcode").as_deref(),
            Some("REFUSED"),
            "{body}"
        );

        let dropping = probe_handler(
            onetdns_security::IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]),
        );
        assert!(
            resolve_probe(&dropping, &[idle], r#"{"qname":"blocked.test"}"#).is_err(),
            "버리는 주소에서 온 확인 질의가 답을 받았습니다"
        );
    }
}
