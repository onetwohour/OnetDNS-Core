//! What each client message does to the pool, and the reply it gets.

use super::message::{
    Kind, Reply, Request, ADVERTISE, OPT_CLIENT_ID, OPT_SERVER_ID, OPT_STATUS_CODE, REPLY,
    STATUS_NOT_ON_LINK, STATUS_NO_ADDRS_AVAIL, STATUS_NO_BINDING, STATUS_SUCCESS,
};
use super::pool::{Binding, Ia, Lease6Pool};
use super::Dhcp6Config;

/// RFC 9915 recommended T1 and T2 for the configured lease, without overflow.
fn renewal_timers(lease: u32) -> (u32, u32) {
    if lease == u32::MAX {
        return (u32::MAX, u32::MAX);
    }
    (lease / 2, (u64::from(lease) * 4 / 5) as u32)
}

/// Whether the message is for this server and has what its kind needs. Solicit, Confirm and
/// Rebind go to every server; the others that touch a lease must name this one, or it would
/// answer requests sent to another.
fn acceptable(request: &Request, cfg: &Dhcp6Config) -> bool {
    let names_us = |server_id: &[u8]| server_id == cfg.server_duid;
    let to_us = match request.kind {
        Kind::Solicit | Kind::Confirm | Kind::Rebind => request.server_id.is_none(),
        Kind::Request | Kind::Renew | Kind::Release | Kind::Decline => {
            request.server_id.is_some_and(names_us)
        }
        Kind::InformationRequest => request.server_id.is_none_or(names_us),
    };
    let complete = match request.kind {
        // Devices that saw the O flag in a router advertisement ask for settings only.
        Kind::InformationRequest => request.ia_count == 0 && !request.has_other_ias,
        _ => request.client_id.is_some() && request.ia_count > 0,
    };
    to_us && complete
}

/// Whether this server hands out the address.
fn in_range(cfg: &Dhcp6Config, address: u128) -> bool {
    (u128::from(cfg.range_start)..=u128::from(cfg.range_end)).contains(&address)
}

/// Whether the address is in a /64 the range reaches. Interface IDs are 64 bits (RFC 4291), so
/// a /64 is not split between links.
fn on_link(cfg: &Dhcp6Config, address: u128) -> bool {
    let subnet = |address: u128| address >> 64;
    (subnet(cfg.range_start.into())..=subnet(cfg.range_end.into())).contains(&subnet(address))
}

/// Success when every address of the IAs is on this link, else NotOnLink. `None` without an
/// address, which gets no reply.
fn confirmation(request: &Request, cfg: &Dhcp6Config) -> Option<u16> {
    let mut addresses = request.ias().flat_map(|ia| ia.addresses()).peekable();
    addresses.peek()?;
    Some(if addresses.all(|address| on_link(cfg, address)) {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_ON_LINK
    })
}

/// `None` for a message that gets no reply. Nothing changes in the pool unless the reply fits.
pub(super) fn handle(
    request: &Request,
    pool: &mut Lease6Pool,
    cfg: &Dhcp6Config,
) -> Option<Vec<u8>> {
    if !acceptable(request, cfg) {
        return None;
    }
    let message_type = if request.kind == Kind::Solicit {
        ADVERTISE
    } else {
        REPLY
    };
    let mut reply = Reply::new(message_type, request.txid);
    if let Some(client_id) = request.client_id {
        reply.option(OPT_CLIENT_ID, client_id)?;
    }
    reply.option(OPT_SERVER_ID, &cfg.server_duid)?;
    match request.kind {
        Kind::Confirm => {
            reply.option(OPT_STATUS_CODE, &confirmation(request, cfg)?.to_be_bytes())?;
            return Some(reply.into_bytes());
        }
        Kind::Release | Kind::Decline => {
            reply.option(OPT_STATUS_CODE, &STATUS_SUCCESS.to_be_bytes())?;
        }
        _ => {
            if !cfg.dns.is_empty() {
                reply.dns_servers(&cfg.dns)?;
            }
            if request.wants_dnr {
                for value in &cfg.dnr {
                    reply.option(crate::dnr::OPTION_V6_DNR, value)?;
                }
            }
        }
    }
    reply.reserve_ias(request.ia_count)?;

    let timers = renewal_timers(cfg.lease_secs);
    let mut issued = false;
    let mut answered = false;
    for ia in request.ias() {
        let holder = Ia::new(request.client_id?, ia.iaid)?;
        let named = |held: &Binding| ia.addresses().any(|address| address == held.ip);
        let owned = |held: &Binding| held.leased && named(held);
        // `None` leaves the IA out of the reply.
        let held = match request.kind {
            Kind::Solicit => Some(pool.offer(&holder).ok_or(STATUS_NO_ADDRS_AVAIL)),
            // Addresses in a Request are hints, and a client may send none.
            Kind::Request => Some(
                pool.lease(&holder, |held| {
                    ia.addresses().next().is_none() || named(held)
                })
                .ok_or(STATUS_NO_ADDRS_AVAIL),
            ),
            Kind::Renew => Some(pool.lease(&holder, owned).ok_or(STATUS_NO_BINDING)),
            // Addresses outside the range are for the server that gave them to answer.
            Kind::Rebind => match pool.lease(&holder, owned) {
                Some(ip) => Some(Ok(ip)),
                None => ia
                    .addresses()
                    .any(|address| in_range(cfg, address))
                    .then_some(Err(STATUS_NO_BINDING)),
            },
            Kind::Release => (!pool.release(&holder, owned)).then_some(Err(STATUS_NO_BINDING)),
            Kind::Decline => (!pool.decline(&holder, owned)).then_some(Err(STATUS_NO_BINDING)),
            // A Confirm is answered above, and an Information-request has no IA.
            Kind::Confirm | Kind::InformationRequest => None,
        };
        match held {
            Some(Ok(ip)) => reply.ia_address(ia.iaid, timers, ip, cfg.lease_secs),
            Some(Err(status)) => reply.ia_status(ia.iaid, status),
            None => continue,
        }
        answered = true;
        issued |= matches!(held, Some(Ok(_))) && request.kind != Kind::Solicit;
    }
    // Another server may hold the IAs.
    if request.kind == Kind::Rebind && !answered {
        return None;
    }
    if issued {
        onetdns_core::debug!(
            event = "dhcp6.lease_issued",
            active = pool.active(),
            "Issued a DHCPv6 lease"
        );
    }
    Some(reply.into_bytes())
}

#[cfg(test)]
#[path = "../../tests/unit/dhcp6/reply.rs"]
mod tests;
