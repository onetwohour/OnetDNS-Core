//! Shares DHCPv4 bindings with the servers in `cluster_peers`: each sends its own to the others
//! every 30 seconds, and each takes in those newer than what it holds.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_control::ChangeError;
use onetdns_core::json::{self, Json};
use onetdns_core::mac::{parse_mac, MacText};
use onetdns_core::MutexExt;
use onetdns_edge::dhcp;

use crate::config::RestartHook;
use crate::threads::{sleep_or_shutdown, JobGroup};

/// Starts the thread sending bindings to the other servers.
fn spawn_lease_sync(
    pool: Arc<Mutex<dhcp::LeasePool>>,
    peers: Vec<String>,
    token: onetdns_core::SecretString,
    resolver: onetdns_http::HostResolver,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    if peers.is_empty() || token.is_empty() {
        return Ok(None);
    }
    std::thread::Builder::new()
        .name("dhcp-sync".into())
        .spawn(move || loop {
            if sleep_or_shutdown(30, &shutdown) {
                break;
            }
            let items: Vec<String> = pool
                .lock_recover()
                .peer_snapshot()
                .iter()
                .map(binding_json)
                .collect();
            if items.is_empty() {
                continue;
            }
            for peer in &peers {
                let url = format!("{}/v1/dhcp/leases", peer.trim_end_matches('/'));
                let mut post = |body: &str| send(&url, token.as_str(), &resolver, body);
                match deliver(&items, &mut post) {
                    Ok(requests) => onetdns_core::debug!(
                        event = "dhcp.lease_sync_sent",
                        peer = %peer,
                        bindings = items.len(),
                        requests,
                        "The peer node took the DHCP bindings"
                    ),
                    Err(error) => onetdns_core::warn!(
                        event = "dhcp.lease_sync_failed",
                        peer = %peer,
                        bindings = items.len(),
                        error = %error,
                        "Could not replicate DHCP leases to peer node"
                    ),
                }
            }
        })
        .map(Some)
}

/// Posts one request of bindings to a peer.
fn send(
    url: &str,
    token: &str,
    resolver: &onetdns_http::HostResolver,
    body: &str,
) -> Result<Answer, String> {
    // The answer is a count or the reason the peer refused this request; a reason longer than the
    // request is cut.
    let response = onetdns_http::post(url, Some(Duration::from_secs(3)), body.len() as u64)
        .header("Authorization", &format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .resolver(resolver.clone())
        .body_string(body)
        .call()
        .map_err(|error| error.to_string())?;
    answer(response.status, &response.body)
}

/// How a peer answered one request.
#[derive(Debug, PartialEq)]
enum Answer {
    Took,
    TooLarge,
}

fn answer(status: u16, body: &[u8]) -> Result<Answer, String> {
    match status {
        200..=299 => Ok(Answer::Took),
        413 => Ok(Answer::TooLarge),
        _ => {
            let error = std::str::from_utf8(body)
                .ok()
                .and_then(|text| json::parse(text).ok())
                .and_then(|reply| reply.get("error")?.as_str().map(str::to_owned));
            Err(match error {
                Some(error) => format!("HTTP {status}: {error}"),
                None => format!("HTTP {status}"),
            })
        }
    }
}

/// Sends `items` in one request, or in halves while the peer answers that a request is too large.
/// Returns how many requests the peer took.
fn deliver(
    items: &[String],
    post: &mut impl FnMut(&str) -> Result<Answer, String>,
) -> Result<usize, String> {
    match post(&format!("[{}]", items.join(",")))? {
        Answer::Took => Ok(1),
        Answer::TooLarge if items.len() > 1 => {
            let (first, rest) = items.split_at(items.len() / 2);
            Ok(deliver(first, post)? + deliver(rest, post)?)
        }
        Answer::TooLarge => Err("The peer node takes no request as large as one binding".into()),
    }
}

fn binding_json(binding: &dhcp::Binding) -> String {
    let identity = json::escape(&binding.identity.to_text());
    let (expiry, changed) = (binding.expiry, binding.changed);
    let Some(held) = &binding.held else {
        return format!(
            "{{\"identity\":{identity},\"expiry\":\"{expiry}\",\"changed\":\"{changed}\",\"ended\":true}}"
        );
    };
    let hostname = held
        .hostname
        .as_deref()
        .map(|name| format!(",\"hostname\":{}", json::escape(name)))
        .unwrap_or_default();
    format!(
        "{{\"identity\":{identity},\"mac\":\"{}\",\"ip\":\"{}\",\"expiry\":\"{expiry}\",\"changed\":\"{changed}\"{hostname}}}",
        MacText::new(held.mac),
        held.ip
    )
}

/// Runs only with a DHCPv4 pool, cluster peers and a control token; a config change stops and joins
/// the previous job, then starts a new one.
pub(crate) fn lease_sync_restart(
    jobs: Arc<JobGroup>,
    dhcp_slot: Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    resolver: onetdns_http::HostResolver,
) -> RestartHook {
    Arc::new(move |next: &Config| -> Result<(), String> {
        let stop = jobs.restart();
        let Some(pool) = dhcp_slot.lock_recover().clone() else {
            return Ok(());
        };
        if next.cluster_peers.is_empty() || next.control_token.is_empty() {
            return Ok(());
        }
        pool.lock_recover().share();
        let thread = spawn_lease_sync(
            pool,
            next.cluster_peers.clone(),
            next.control_token.clone(),
            resolver.clone(),
            stop,
        )
        .map_err(|error| format!("Could not start the DHCP lease sync thread: {error}"))?;
        if let Some(thread) = thread {
            jobs.keep("dhcp-lease-sync", thread);
        }
        onetdns_core::info!(
            event = "dhcp.lease_sync_started",
            peers = next.cluster_peers.len(),
            "Starting DHCP lease sync (every 30 seconds)"
        );
        Ok(())
    })
}

/// Takes in the bindings a peer sent; one malformed entry rejects the whole batch.
pub(crate) fn apply_lease_sync(
    pool: &Arc<Mutex<dhcp::LeasePool>>,
    body: &str,
) -> Result<String, ChangeError> {
    let parsed = json::parse(body).map_err(|e| format!("Invalid JSON request body: {e}"))?;
    let items: Vec<&Json> = match &parsed {
        Json::Arr(items) => items.iter().collect(),
        single => vec![single],
    };
    if items.is_empty() {
        return Ok("{\"synced\":0}".to_string());
    }
    let batch = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            binding(item).map_err(|what| format!("Lease item {}: {what}", index + 1))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut locked = pool.lock_recover();
    // Leases taken in now would give way to the lent file once it is read.
    if !locked.take_lease_file() {
        return Err(ChangeError::Refused(
            "The DHCP lease file cannot be read yet; send the leases again later".to_string(),
        ));
    }
    let taken = locked.merge(batch)?;
    drop(locked);
    dhcp::save_unlocked(pool);
    Ok(format!("{{\"synced\":{taken}}}"))
}

fn binding(item: &Json) -> Result<dhcp::Binding, String> {
    let text = |key: &str| item.get(key).and_then(Json::as_str);
    let decimal = |key: &str| {
        item.get(key)
            .map(|value| {
                value
                    .as_str()
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| format!("{key} must be a decimal string within the u64 range"))
            })
            .transpose()
    };
    let identity = text("identity").ok_or("identity is required")?;
    let identity = dhcp::ClientIdentity::from_text(identity)
        .ok_or("identity must be mac:<12 hex digits> or id:<4 to 510 hex digits>")?;
    let expiry =
        decimal("expiry")?.ok_or("expiry must be a decimal string within the u64 range")?;
    let changed = decimal("changed")?.unwrap_or(0);
    let ended = match item.get("ended") {
        None => false,
        Some(ended) => ended.as_bool().ok_or("ended must be true or false")?,
    };
    if ended {
        if ["mac", "ip", "hostname"]
            .iter()
            .any(|key| item.get(key).is_some())
        {
            return Err("an ended lease has no mac, ip or hostname".into());
        }
        return Ok(dhcp::Binding {
            identity,
            changed,
            expiry,
            held: None,
        });
    }
    let mac = parse_mac(text("mac").ok_or("mac is required")?).ok_or("mac is malformed")?;
    if identity
        .hardware()
        .is_some_and(|identity_mac| identity_mac != mac)
    {
        return Err("The MAC fallback identity does not match mac".into());
    }
    let ip = text("ip")
        .ok_or("ip is required")?
        .parse()
        .map_err(|_| "ip is malformed")?;
    let hostname = text("hostname").map(String::from);
    if hostname
        .as_deref()
        .is_some_and(|value| !dhcp::valid_hostname(value))
    {
        return Err(
            "hostname must be 1 to 255 bytes and cannot contain spaces or control characters"
                .into(),
        );
    }
    Ok(dhcp::Binding {
        identity,
        changed,
        expiry,
        held: Some(dhcp::Held { mac, ip, hostname }),
    })
}

#[cfg(test)]
mod tests;
