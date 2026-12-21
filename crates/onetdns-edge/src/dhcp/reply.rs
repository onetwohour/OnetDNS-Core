//! What each client message does to the pool, and the reply it gets.

use std::net::Ipv4Addr;

use super::message::{
    opt_ipv4, DhcpMessage, ACK, BROADCAST_FLAG, DECLINE, DISCOVER, FIXED_LEN, MAGIC, NAK, OFFER,
    OPT_BOOTFILE, OPT_DNS, OPT_DOMAIN_NAME, OPT_LEASE_TIME, OPT_MAX_MESSAGE_SIZE, OPT_MSG_TYPE,
    OPT_PARAMETER_REQUEST_LIST, OPT_REQUESTED_IP, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK,
    OPT_TFTP_SERVER_NAME, RELEASE, REQUEST,
};
use super::pool::LeasePool;
use super::DhcpConfig;

/// Datagram every client takes (RFC 2131); a larger one only when option 57 asks for it.
const MIN_REPLY_DATAGRAM: usize = 576;
/// Keeps a reply in one Ethernet frame whatever option 57 claims.
const MAX_REPLY_DATAGRAM: usize = 1500;
const IPV4_UDP_HEADERS: usize = 20 + 8;

/// What a client asked for, settled before any state changes.
enum ClientAction {
    Discover,
    Request { target: Ipv4Addr, selecting: bool },
    Decline { target: Ipv4Addr },
    Release { target: Ipv4Addr },
}

/// `Some(None)` when absent, `None` when present but not 4 bytes.
fn optional_ipv4_option(req: &DhcpMessage, code: u8) -> Option<Option<Ipv4Addr>> {
    match req.option(code) {
        Some(raw) => Some(Some(opt_ipv4(raw)?)),
        None => Some(None),
    }
}

/// Checks the RFC 2131 field combination for each client state before any state changes.
fn classify_client_action(req: &DhcpMessage, server_ip: Ipv4Addr) -> Option<ClientAction> {
    if req.flags & !BROADCAST_FLAG != 0
        || req.yiaddr != Ipv4Addr::UNSPECIFIED
        || req.siaddr != Ipv4Addr::UNSPECIFIED
    {
        return None;
    }
    let requested = optional_ipv4_option(req, OPT_REQUESTED_IP)?;
    let server = optional_ipv4_option(req, OPT_SERVER_ID)?;

    match req.msg_type()? {
        DISCOVER if req.ciaddr == Ipv4Addr::UNSPECIFIED && server.is_none() => {
            Some(ClientAction::Discover)
        }
        REQUEST => match (server, requested, req.ciaddr) {
            (Some(selected), Some(target), ciaddr)
                if selected == server_ip && ciaddr == Ipv4Addr::UNSPECIFIED =>
            {
                Some(ClientAction::Request {
                    target,
                    selecting: true,
                })
            }
            (None, Some(target), ciaddr) if ciaddr == Ipv4Addr::UNSPECIFIED => {
                Some(ClientAction::Request {
                    target,
                    selecting: false,
                })
            }
            (None, None, ciaddr) if ciaddr != Ipv4Addr::UNSPECIFIED => {
                Some(ClientAction::Request {
                    target: ciaddr,
                    selecting: false,
                })
            }
            _ => None,
        },
        DECLINE
            if req.flags == 0
                && req.ciaddr == Ipv4Addr::UNSPECIFIED
                && server == Some(server_ip) =>
        {
            Some(ClientAction::Decline { target: requested? })
        }
        RELEASE
            if req.flags == 0
                && req.ciaddr != Ipv4Addr::UNSPECIFIED
                && requested.is_none()
                && server == Some(server_ip) =>
        {
            Some(ClientAction::Release { target: req.ciaddr })
        }
        _ => None,
    }
}

/// Stays out of requests for another server, and refuses addresses another client holds or has
/// reserved; confirming them puts two clients on one address.
pub fn handle(req: &DhcpMessage, pool: &mut LeasePool, cfg: &DhcpConfig) -> Option<DhcpMessage> {
    let identity = req.client_identity();
    match classify_client_action(req, cfg.server_ip)? {
        ClientAction::Discover => {
            let ip = pool.allocate(&identity)?;
            // The client's lease already holds its address; an offer would take a second place.
            if !pool.holds_lease(&identity, ip) && !pool.hold_offer(&identity, req.xid, ip) {
                return None;
            }
            Some(build_reply(req, OFFER, Ipv4Addr::from(ip), cfg))
        }
        ClientAction::Request { target, selecting } => {
            let want_u = u32::from(target);
            if selecting
                && !pool.consume_offer(&identity, req.xid, want_u)
                && !pool.holds_lease(&identity, want_u)
            {
                onetdns_core::debug!(event = "dhcp4.request_rejected", identity = %identity.to_text(), requested = %target, reason = "no_matching_offer", "Declined a request to confirm an address this server never offered");
                return Some(build_reply(req, NAK, Ipv4Addr::UNSPECIFIED, cfg));
            }
            if let Some(rip) = pool.reservation_ip(&identity) {
                if rip != want_u {
                    onetdns_core::debug!(event = "dhcp4.request_rejected", identity = %identity.to_text(), requested = %target, reserved = %Ipv4Addr::from(rip), reason = "reserved_address_mismatch", "Declined a request for an address other than the static lease");
                    return Some(build_reply(req, NAK, Ipv4Addr::UNSPECIFIED, cfg));
                }
                if !pool.address_used_by_other(&identity, rip)
                    && pool.commit(&identity, req.chaddr, rip, req.hostname())
                {
                    return Some(build_reply(req, ACK, Ipv4Addr::from(rip), cfg));
                }
                onetdns_core::debug!(event = "dhcp4.request_rejected", identity = %identity.to_text(), requested = %Ipv4Addr::from(rip), reason = "reserved_address_unavailable", "Declined because the static lease address cannot be confirmed safely");
                return Some(build_reply(req, NAK, Ipv4Addr::UNSPECIFIED, cfg));
            }
            let used_by_other = pool.address_used_by_other(&identity, want_u);
            if pool.in_dynamic_range(want_u) && !used_by_other {
                if pool.commit(&identity, req.chaddr, want_u, req.hostname()) {
                    Some(build_reply(req, ACK, target, cfg))
                } else {
                    onetdns_core::debug!(event = "dhcp4.request_rejected", identity = %identity.to_text(), requested = %target, reason = "lease_state_limit", "Not confirming a new address because the lease table is full");
                    Some(build_reply(req, NAK, Ipv4Addr::UNSPECIFIED, cfg))
                }
            } else {
                // A client unknown here that asks for an address on this subnet but outside
                // this pool got it from another server. RFC 2131 says not to answer clients
                // without a record; a NAK would make it drop that address. Addresses in this
                // pool are ours to refuse, and one off the subnet means the client moved
                // networks: both get a NAK.
                let outside_pool = !pool.in_dynamic_range(want_u);
                if !selecting
                    && outside_pool
                    && in_served_subnet(target, cfg)
                    && !pool.has_record(&identity)
                {
                    onetdns_core::debug!(event = "dhcp4.request_ignored", identity = %identity.to_text(), requested = %target, reason = "unknown_client", "Not answering a same-network address request from an unknown client");
                    return None;
                }
                let reason = if outside_pool {
                    "out_of_range"
                } else {
                    "used_by_other"
                };
                onetdns_core::debug!(event = "dhcp4.request_rejected", identity = %identity.to_text(), requested = %target, reason = reason, "Declined because the requested address cannot be given");
                Some(build_reply(req, NAK, Ipv4Addr::UNSPECIFIED, cfg))
            }
        }
        ClientAction::Release { target } => {
            pool.release(&identity, u32::from(target));
            None
        }
        ClientAction::Decline { target } => {
            pool.decline(&identity, u32::from(target));
            None
        }
    }
}

fn in_served_subnet(ip: Ipv4Addr, cfg: &DhcpConfig) -> bool {
    let mask = u32::from(cfg.subnet_mask);
    u32::from(ip) & mask == u32::from(cfg.server_ip) & mask
}

/// Refusals carry no configuration values.
pub(super) fn build_reply(
    req: &DhcpMessage,
    mtype: u8,
    yiaddr: Ipv4Addr,
    cfg: &DhcpConfig,
) -> DhcpMessage {
    let mut options = vec![
        (OPT_MSG_TYPE, vec![mtype]),
        (OPT_SERVER_ID, cfg.server_ip.octets().to_vec()),
    ];
    if mtype != NAK {
        options.push((OPT_LEASE_TIME, cfg.lease_secs.to_be_bytes().to_vec()));
        options.push((OPT_SUBNET_MASK, cfg.subnet_mask.octets().to_vec()));
        options.push((OPT_ROUTER, cfg.router.octets().to_vec()));
        let dns: Vec<u8> = cfg.dns.iter().flat_map(|d| d.octets()).collect();
        if !dns.is_empty() {
            options.push((OPT_DNS, dns));
        }

        if let Some(domain) = &cfg.domain_name {
            options.push((OPT_DOMAIN_NAME, domain.as_bytes().to_vec()));
        }
        if let Some(tftp) = cfg.tftp_server {
            options.push((OPT_TFTP_SERVER_NAME, tftp.to_string().into_bytes()));
        }
        if let Some(bf) = &cfg.boot_file {
            options.push((OPT_BOOTFILE, bf.as_bytes().to_vec()));
        }
        let requested = req.option(OPT_PARAMETER_REQUEST_LIST);
        if requested.is_some_and(|codes| codes.contains(&crate::dnr::OPTION_V4_DNR)) {
            push_dnr(&mut options, &cfg.dnr, reply_capacity(req));
        }
    }
    DhcpMessage {
        op: 2,
        xid: req.xid,
        flags: if mtype == NAK && req.giaddr != Ipv4Addr::UNSPECIFIED {
            req.flags | BROADCAST_FLAG
        } else {
            req.flags
        },
        ciaddr: if mtype == ACK {
            req.ciaddr
        } else {
            Ipv4Addr::UNSPECIFIED
        },
        yiaddr,

        siaddr: if mtype != NAK {
            cfg.tftp_server.unwrap_or(cfg.server_ip)
        } else {
            Ipv4Addr::UNSPECIFIED
        },
        giaddr: req.giaddr,
        chaddr: req.chaddr,
        client_identifier: None,
        options,
    }
}

/// Longest DHCP message the client takes: the option 57 datagram size, kept within 576 and 1500
/// bytes, less the IP and UDP headers.
fn reply_capacity(req: &DhcpMessage) -> usize {
    let asked = req
        .option(OPT_MAX_MESSAGE_SIZE)
        .and_then(|value| <[u8; 2]>::try_from(value).ok())
        .map_or(0, |value| usize::from(u16::from_be_bytes(value)));
    asked.clamp(MIN_REPLY_DATAGRAM, MAX_REPLY_DATAGRAM) - IPV4_UDP_HEADERS
}

/// Adds the DNR instances that fit in `capacity`, in priority order, as RFC 3396 fragments of
/// option 162.
fn push_dnr(options: &mut Vec<(u8, Vec<u8>)>, instances: &[Vec<u8>], capacity: usize) {
    let used = FIXED_LEN
        + MAGIC.len()
        + options
            .iter()
            .map(|(_, value)| 2 + value.len())
            .sum::<usize>()
        + 1;
    let mut value = Vec::new();
    let mut left_out = 0usize;
    for instance in instances {
        let len = value.len() + instance.len();
        if used + len + 2 * len.div_ceil(255) <= capacity {
            value.extend_from_slice(instance);
        } else {
            left_out += 1;
        }
    }
    if left_out > 0 {
        onetdns_core::debug!(
            event = "dhcp4.dnr_left_out",
            left_out,
            capacity,
            "Left out encrypted DNS announcements that do not fit the client's DHCP message size"
        );
    }
    for fragment in value.chunks(255) {
        options.push((crate::dnr::OPTION_V4_DNR, fragment.to_vec()));
    }
}

#[cfg(test)]
mod tests;
