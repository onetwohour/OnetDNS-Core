//! Resolving a host name through bootstrap servers instead of this server's own resolver, for the
//! hosts the server itself connects to: upstreams and list downloads.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_proto::alias::{next_alias, MAX_ALIASES};
use onetdns_proto::Message;

use crate::deadline::deadline_after;
use crate::udp::udp_exchange;
use crate::{next_id, with_query_wire};

/// Connecting to an encrypted upstream needs its address, and that lookup cannot go through the
/// upstream itself, so a separate bootstrap server is used. Only addresses on the queried name's
/// CNAME chain are accepted; using addresses of other names in the response would let the bootstrap
/// server steer this server anywhere.
pub fn resolve_via_bootstrap(
    host: &str,
    bootstrap: &[std::net::IpAddr],
    timeout: Duration,
) -> Option<(std::net::IpAddr, u32)> {
    let servers: Vec<SocketAddr> = bootstrap
        .iter()
        .map(|&ip| SocketAddr::new(ip, 53))
        .collect();
    resolve_via(host, &servers, timeout)
}

fn resolve_via(
    host: &str,
    servers: &[SocketAddr],
    timeout: Duration,
) -> Option<(std::net::IpAddr, u32)> {
    use onetdns_proto::{Name, RecordType};
    if servers.is_empty() {
        return None;
    }
    let deadline = deadline_after(timeout);
    let mut current = Name::from_str(host).ok()?;
    // One budget for the whole chain, however many responses it takes. Each step spends at least
    // one alias, so a loop ends too.
    let mut aliases_left = MAX_ALIASES;
    let mut chain_ttl: Option<u32> = None;
    loop {
        let mut cname: Option<(Name, u32, usize)> = None;
        for (round, qtype) in [RecordType::A, RecordType::AAAA].into_iter().enumerate() {
            let mut q = Message::query(0, current.clone(), qtype);
            for (index, &server) in servers.iter().enumerate() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return None;
                }
                // Each try left gets an even share, so a server that does not answer leaves the
                // others their turn.
                let tries_left = (2 - round) * servers.len() - index;
                let share = remaining / u32::try_from(tries_left).unwrap_or(u32::MAX);
                q.header.id = next_id();
                let asked = with_query_wire(&q, |wire| {
                    udp_exchange(server, wire, q.header.id, &q, share)
                });
                let Ok(Ok(resp)) = asked else {
                    continue;
                };
                let (address, next) = bootstrap_answer(&resp, &current, qtype, aliases_left);
                if let Some((address, ttl)) = address {
                    return Some((address, chain_ttl.map_or(ttl, |previous| previous.min(ttl))));
                }
                if let Some((next, ttl, followed)) = next {
                    match &mut cname {
                        Some((existing, existing_ttl, existing_followed))
                            if existing.eq_ignore_case(&next) =>
                        {
                            *existing_ttl = (*existing_ttl).min(ttl);
                            *existing_followed = (*existing_followed).max(followed);
                        }
                        Some(_) => return None,
                        None => cname = Some((next, ttl, followed)),
                    }
                }
            }
        }
        let (next, ttl, followed) = cname?;
        aliases_left -= followed;
        chain_ttl = Some(chain_ttl.map_or(ttl, |previous| previous.min(ttl)));
        current = next;
    }
}

/// Collects addresses only for names on the alias chain, following at most `limit` aliases. A
/// response whose chains disagree or run past the limit is discarded whole. Where the chain ends
/// comes with the lowest TTL on the way and the number of aliases followed.
fn bootstrap_answer(
    response: &Message,
    start: &onetdns_proto::Name,
    qtype: onetdns_proto::RecordType,
    limit: usize,
) -> (
    Option<(std::net::IpAddr, u32)>,
    Option<(onetdns_proto::Name, u32, usize)>,
) {
    use onetdns_proto::{RData, RecordType, ResponseCode};
    if response.header.rcode != ResponseCode::NoError.0 {
        return (None, None);
    }
    let mut current = start.clone();
    let mut cname = None;
    let mut chain_ttl: Option<u32> = None;
    for followed in 0..=limit {
        let next = match next_alias(&current, onetdns_proto::DnsClass::IN, &response.answers) {
            Ok(next) => next.map(|alias| alias.target().clone()),
            Err(_) => return (None, None),
        };
        if let Some((address, ttl)) = response.answers.iter().find_map(|answer| {
            if !answer.name.eq_ignore_case(&current) || answer.rtype != qtype {
                return None;
            }
            let address = match (&answer.rdata, qtype) {
                (RData::A(ip), RecordType::A) => std::net::IpAddr::V4(*ip),
                (RData::Aaaa(ip), RecordType::AAAA) => std::net::IpAddr::V6(*ip),
                _ => return None,
            };
            Some((address, answer.ttl))
        }) {
            return (
                Some((address, chain_ttl.map_or(ttl, |previous| previous.min(ttl)))),
                cname,
            );
        }
        let Some(next) = next else {
            break;
        };
        if followed == limit {
            return (None, None);
        }
        let Some(ttl) = response
            .answers
            .iter()
            .filter(|record| {
                record.class == onetdns_proto::DnsClass::IN
                    && record.name.eq_ignore_case(&current)
                    && matches!(&record.rdata, RData::Cname(candidate) if candidate.eq_ignore_case(&next))
            })
            .map(|record| record.ttl)
            .min()
        else {
            return (None, None);
        };
        let effective_ttl = chain_ttl.map_or(ttl, |previous| previous.min(ttl));
        chain_ttl = Some(effective_ttl);
        cname = Some((next.clone(), effective_ttl, followed + 1));
        current = next;
    }
    (None, cname)
}

#[cfg(test)]
#[path = "../tests/unit/bootstrap.rs"]
mod tests;
