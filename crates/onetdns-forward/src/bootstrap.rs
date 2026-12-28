//! Resolving a host name through bootstrap servers instead of this server's own resolver, for the
//! hosts the server itself connects to: upstreams and list downloads.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use onetdns_proto::alias::{next_alias, MAX_ALIASES};
use onetdns_proto::Message;

use crate::authority::query_server;
use crate::deadline::deadline_after;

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
            let q = Message::query(0, current.clone(), qtype);
            for (index, &server) in servers.iter().enumerate() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return None;
                }
                // Each try left gets an even share, so a server that does not answer leaves the
                // others their turn.
                let tries_left = (2 - round) * servers.len() - index;
                let share = remaining / u32::try_from(tries_left).unwrap_or(u32::MAX);
                let Ok(resp) = query_server(server, &q, share) else {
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
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use onetdns_proto::{Name, RData, Record, RecordType};

    #[test]
    /// Otherwise it would connect to an address someone slipped in.
    fn bootstrap_accepts_only_the_queried_cname_chain() {
        let start = Name::from_str("resolver.example").unwrap();
        let target = Name::from_str("edge.example").unwrap();
        let unrelated = Name::from_str("attacker.example").unwrap();
        let mut response = Message::default();
        response.header.response = true;
        response.answers.push(Record::new(
            unrelated,
            60,
            RData::A(Ipv4Addr::new(203, 0, 113, 66)),
        ));
        response
            .answers
            .push(Record::new(start.clone(), 7, RData::Cname(target.clone())));
        response.answers.push(Record::new(
            target,
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));

        let (address, cname) = bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES);
        assert_eq!(address, Some(("192.0.2.53".parse().unwrap(), 7)));
        let (cname, ttl, followed) = cname.unwrap();
        assert_eq!(cname.to_ascii_lower(), "edge.example");
        assert_eq!((ttl, followed), (7, 1));

        response.answers.remove(1);
        response.answers.remove(1);
        assert_eq!(
            bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES),
            (None, None)
        );
    }

    #[test]
    fn bootstrap_follows_max_aliases_and_no_more() {
        let link = |index: usize| Name::from_str(&format!("n{index}.example")).unwrap();
        let chain = |aliases: usize| {
            let mut response = Message::default();
            response.header.response = true;
            for index in 0..aliases {
                let alias = RData::Cname(link(index + 1));
                response.answers.push(Record::new(link(index), 60, alias));
            }
            let address = RData::A(Ipv4Addr::new(192, 0, 2, 53));
            response
                .answers
                .push(Record::new(link(aliases), 60, address));
            bootstrap_answer(&response, &link(0), RecordType::A, MAX_ALIASES).0
        };
        assert!(
            chain(MAX_ALIASES).is_some(),
            "별칭 {MAX_ALIASES}개 끝의 주소를 버렸습니다"
        );
        assert!(
            chain(MAX_ALIASES + 1).is_none(),
            "한도를 넘는 별칭을 따라갔습니다"
        );
    }

    #[test]
    fn bootstrap_rejects_conflicting_alias_data() {
        let start = Name::from_str("resolver.example").unwrap();
        let first = Name::from_str("one.example").unwrap();
        let second = Name::from_str("two.example").unwrap();
        let mut response = Message::default();
        response.header.response = true;
        response
            .answers
            .push(Record::new(start.clone(), 60, RData::Cname(first)));
        response
            .answers
            .push(Record::new(start.clone(), 60, RData::Cname(second)));
        assert_eq!(
            bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES),
            (None, None)
        );

        response.answers.truncate(1);
        response.answers.push(Record::new(
            start.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));
        assert_eq!(
            bootstrap_answer(&response, &start, RecordType::A, MAX_ALIASES),
            (None, None)
        );
    }

    /// Answers `n<i>.example` with the aliases from it to `n<i + per>`, or to `n<end>` and its
    /// address.
    fn alias_server(per: usize, end: usize) -> SocketAddr {
        let link = |index: usize| Name::from_str(&format!("n{index}.example")).unwrap();
        let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf) {
                let request = Message::parse(&buf[..len]).unwrap();
                let question = &request.questions[0];
                let name = question.name.to_ascii_lower();
                let start: usize = name[1..name.find('.').unwrap()].parse().unwrap();
                let mut response = Message::default();
                response.header.id = request.header.id;
                response.header.response = true;
                response.questions = request.questions.clone();
                let last = (start + per).min(end);
                for index in start..last {
                    let alias = RData::Cname(link(index + 1));
                    response.answers.push(Record::new(link(index), 60, alias));
                }
                if last == end && question.qtype == RecordType::A {
                    let address = RData::A(Ipv4Addr::new(192, 0, 2, 53));
                    response.answers.push(Record::new(link(end), 60, address));
                }
                let _ = socket.send_to(&response.try_encode().unwrap(), from);
            }
        });
        addr
    }

    #[test]
    /// Each response stays within the limit, so only one count over the chain catches it.
    fn the_alias_limit_covers_the_chain_across_responses() {
        let resolve = |end| {
            resolve_via(
                "n0.example",
                &[alias_server(3, end)],
                Duration::from_secs(5),
            )
        };
        assert!(
            resolve(MAX_ALIASES).is_some(),
            "응답 여러 개에 걸친 별칭 {MAX_ALIASES}개 끝의 주소를 버렸습니다"
        );
        assert!(
            resolve(MAX_ALIASES + 1).is_none(),
            "응답을 넘어 한도보다 많은 별칭을 따라갔습니다"
        );
    }

    #[test]
    fn a_server_that_does_not_answer_leaves_the_next_one_time() {
        let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let servers = [
            silent.local_addr().unwrap(),
            crate::testing::mock_udp(Ipv4Addr::new(192, 0, 2, 53)),
        ];
        let found = resolve_via("resolver.example", &servers, Duration::from_millis(800));
        assert_eq!(
            found.map(|(address, _)| address),
            Some("192.0.2.53".parse().unwrap()),
            "응답 없는 첫 서버가 기한을 다 썼습니다"
        );
    }

    #[test]
    fn bootstrap_timeout_is_an_overall_deadline() {
        let started = Instant::now();
        assert!(resolve_via_bootstrap(
            "resolver.example",
            &["192.0.2.1".parse().unwrap()],
            Duration::ZERO,
        )
        .is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
    }
}
