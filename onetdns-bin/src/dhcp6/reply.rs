//! What each client message does to the pool, and the reply it gets.

use std::collections::HashSet;
use std::net::Ipv6Addr;

use super::message::{
    ia_na_option, ia_na_status_option, oro_lists, parse_ia_na, status_option, valid_duid,
    Dhcp6Message, ADVERTISE, IA_NA_ADDRESS_RESPONSE_WIRE_LEN, INFORMATION_REQUEST,
    MAX_STANDARD_IPV6_UDP_PAYLOAD, OPT_CLIENT_ID, OPT_DNS_SERVERS, OPT_IA_NA, OPT_IA_PD, OPT_IA_TA,
    OPT_ORO, OPT_SERVER_ID, RELEASE, RENEW, REPLY, REQUEST, SOLICIT, STATUS_NO_ADDRS_AVAIL,
    STATUS_NO_BINDING, STATUS_SUCCESS,
};
use super::pool::{Binding, Ia, Lease6Pool};
use super::Dhcp6Config;

/// All DNR options when the request's ORO asks for them, otherwise none.
fn requested_dnr<'a>(req: &Dhcp6Message, cfg: &'a Dhcp6Config) -> &'a [Vec<u8>] {
    let asked = req
        .options
        .iter()
        .any(|(code, value)| *code == OPT_ORO && oro_lists(value, crate::dnr::OPTION_V6_DNR));
    if asked {
        &cfg.dnr
    } else {
        &[]
    }
}

/// RFC 9915 recommended T1 and T2 for the configured lease, without overflow.
fn renewal_timers(lease: u32) -> (u32, u32) {
    if lease == u32::MAX {
        return (u32::MAX, u32::MAX);
    }
    (lease / 2, (u64::from(lease) * 4 / 5) as u32)
}

/// How many IAs fit in a response within the standard UDP payload.
fn response_ia_capacity(
    client_id_len: usize,
    cfg: &Dhcp6Config,
    request_type: u8,
    dnr: &[Vec<u8>],
) -> Option<usize> {
    if !valid_duid(&cfg.server_duid) {
        return None;
    }
    let mut fixed = 4usize;
    fixed = fixed.checked_add(4usize.checked_add(client_id_len)?)?;
    fixed = fixed.checked_add(4usize.checked_add(cfg.server_duid.len())?)?;
    if request_type == RELEASE {
        fixed = fixed.checked_add(4 + 2)?;
    } else if !cfg.dns.is_empty() {
        let dns_bytes = cfg.dns.len().checked_mul(16)?;
        if dns_bytes > usize::from(u16::MAX) {
            return None;
        }
        fixed = fixed.checked_add(4usize.checked_add(dns_bytes)?)?;
    }
    for value in dnr {
        fixed = fixed.checked_add(4usize.checked_add(value.len())?)?;
    }
    let remaining = MAX_STANDARD_IPV6_UDP_PAYLOAD.checked_sub(fixed)?;
    Some(remaining / IA_NA_ADDRESS_RESPONSE_WIRE_LEN)
}

/// Validates every IA_NA once and rejects repeated IAIDs within one message.
fn validate_ia_nas(req: &Dhcp6Message, max_count: usize) -> Option<usize> {
    let mut count = 0usize;
    let mut first_iaid = None;
    let mut seen = None::<HashSet<[u8; 4]>>;
    for (code, data) in &req.options {
        if *code != OPT_IA_NA {
            continue;
        }
        let ia = parse_ia_na(data)?;
        count = count.checked_add(1)?;
        if count > max_count {
            return None;
        }
        match (first_iaid, seen.as_mut()) {
            (None, _) => first_iaid = Some(ia.iaid),
            (Some(first), None) => {
                if first == ia.iaid {
                    return None;
                }
                let mut ids = HashSet::with_capacity(8);
                ids.insert(first);
                ids.insert(ia.iaid);
                seen = Some(ids);
            }
            (Some(_), Some(ids)) => {
                if !ids.insert(ia.iaid) {
                    return None;
                }
            }
        }
    }
    (count > 0).then_some(count)
}

/// Requests that commit must carry this server's server ID; otherwise this server would answer
/// requests sent to another server.
pub fn handle(
    req: &Dhcp6Message,
    pool: &mut Lease6Pool,
    cfg: &Dhcp6Config,
) -> Option<Dhcp6Message> {
    if req.msg_type == INFORMATION_REQUEST {
        return information_reply(req, cfg);
    }
    let client_id = req.option(OPT_CLIENT_ID)?;
    match req.msg_type {
        SOLICIT if req.options.iter().any(|(code, _)| *code == OPT_SERVER_ID) => return None,
        SOLICIT => {}
        REQUEST | RENEW | RELEASE if req.option(OPT_SERVER_ID) == Some(&cfg.server_duid) => {}
        REQUEST | RENEW | RELEASE => return None,
        _ => return None,
    }
    let dnr = if req.msg_type == RELEASE {
        &[][..]
    } else {
        requested_dnr(req, cfg)
    };
    let max_ias = response_ia_capacity(client_id.len(), cfg, req.msg_type, dnr)?;
    let ia_count = validate_ia_nas(req, max_ias)?;
    let response_type = if req.msg_type == SOLICIT {
        ADVERTISE
    } else {
        REPLY
    };
    let mut options = Vec::with_capacity(2 + ia_count + usize::from(!cfg.dns.is_empty()));
    options.push((OPT_CLIENT_ID, client_id.to_vec()));
    options.push((OPT_SERVER_ID, cfg.server_duid.clone()));
    let lease = cfg.lease_secs;
    let (t1, t2) = renewal_timers(lease);

    for (_, data) in req.options.iter().filter(|(code, _)| *code == OPT_IA_NA) {
        let ia = parse_ia_na(data)?;
        let holder = Ia::new(client_id, ia.iaid)?;
        let named = |held: &Binding| ia.contains_address(held.ip);
        let answer = match req.msg_type {
            SOLICIT => pool.offer(&holder).ok_or(STATUS_NO_ADDRS_AVAIL),
            // Addresses in a Request are hints, and a client may send none.
            REQUEST => pool
                .lease(&holder, |held| ia.first_address().is_none() || named(held))
                .ok_or(STATUS_NO_ADDRS_AVAIL),
            RENEW => pool
                .lease(&holder, |held| held.leased && named(held))
                .ok_or(STATUS_NO_BINDING),
            RELEASE if pool.release(&holder, |held| held.leased && named(held)) => continue,
            RELEASE => Err(STATUS_NO_BINDING),
            _ => return None,
        };
        options.push(match answer {
            Ok(ip) => ia_na_option(ia.iaid, t1, t2, Ipv6Addr::from(ip), lease),
            Err(status) => ia_na_status_option(ia.iaid, status),
        });
    }
    if req.msg_type == RELEASE {
        options.push(status_option(STATUS_SUCCESS));
    } else if !cfg.dns.is_empty() {
        let dns: Vec<u8> = cfg.dns.iter().flat_map(|d| d.octets()).collect();
        options.push((OPT_DNS_SERVERS, dns));
    }
    for value in dnr {
        options.push((crate::dnr::OPTION_V6_DNR, value.clone()));
    }
    Some(Dhcp6Message {
        msg_type: response_type,
        txid: req.txid,
        options,
    })
}

/// Devices that saw the O flag in a router advertisement ask for DNS servers only this way. Per RFC
/// 8415, requests carrying IA options or naming another server are dropped.
fn information_reply(req: &Dhcp6Message, cfg: &Dhcp6Config) -> Option<Dhcp6Message> {
    if req
        .options
        .iter()
        .any(|(code, _)| matches!(*code, OPT_IA_NA | OPT_IA_TA | OPT_IA_PD))
    {
        return None;
    }
    if req
        .option(OPT_SERVER_ID)
        .is_some_and(|server| server != cfg.server_duid.as_slice())
    {
        return None;
    }
    let mut options = Vec::with_capacity(3);
    if let Some(client_id) = req.option(OPT_CLIENT_ID) {
        if !valid_duid(client_id) {
            return None;
        }
        options.push((OPT_CLIENT_ID, client_id.to_vec()));
    }
    options.push((OPT_SERVER_ID, cfg.server_duid.clone()));
    if !cfg.dns.is_empty() {
        options.push((
            OPT_DNS_SERVERS,
            cfg.dns.iter().flat_map(|d| d.octets()).collect(),
        ));
    }
    for value in requested_dnr(req, cfg) {
        options.push((crate::dnr::OPTION_V6_DNR, value.clone()));
    }
    Some(Dhcp6Message {
        msg_type: REPLY,
        txid: req.txid,
        options,
    })
}

#[cfg(test)]
mod tests;
