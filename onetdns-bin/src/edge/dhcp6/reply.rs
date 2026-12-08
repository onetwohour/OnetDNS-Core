//! What each client message does to the pool, and the reply it gets.

use super::message::{
    Kind, Reply, Request, ADVERTISE, OPT_CLIENT_ID, OPT_SERVER_ID, OPT_STATUS_CODE, REPLY,
    STATUS_NO_ADDRS_AVAIL, STATUS_NO_BINDING, STATUS_SUCCESS,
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

/// Whether the message names a server and has IAs as its kind must. One that changes a lease must
/// name this server; otherwise this server would answer requests sent to another.
fn acceptable(request: &Request, cfg: &Dhcp6Config) -> bool {
    let names_us = |server_id: &[u8]| server_id == cfg.server_duid;
    let to_us = match request.kind {
        Kind::Solicit => request.server_id.is_none(),
        Kind::Request | Kind::Renew | Kind::Release => request.server_id.is_some_and(names_us),
        Kind::InformationRequest => request.server_id.is_none_or(names_us),
    };
    let complete = match request.kind {
        // Devices that saw the O flag in a router advertisement ask for settings only.
        Kind::InformationRequest => request.ia_count == 0 && !request.has_other_ias,
        _ => request.ia_count > 0,
    };
    to_us && complete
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
    if request.kind == Kind::Release {
        reply.option(OPT_STATUS_CODE, &STATUS_SUCCESS.to_be_bytes())?;
    } else {
        if !cfg.dns.is_empty() {
            reply.dns_servers(&cfg.dns)?;
        }
        if request.wants_dnr {
            for value in &cfg.dnr {
                reply.option(crate::transport::dnr::OPTION_V6_DNR, value)?;
            }
        }
    }
    reply.reserve_ias(request.ia_count)?;

    let timers = renewal_timers(cfg.lease_secs);
    let mut issued = false;
    for ia in request.ias() {
        let holder = Ia::new(request.client_id?, ia.iaid)?;
        let named = |held: &Binding| ia.addresses().any(|address| address == held.ip);
        let held = match request.kind {
            Kind::Solicit => pool.offer(&holder).ok_or(STATUS_NO_ADDRS_AVAIL),
            // Addresses in a Request are hints, and a client may send none.
            Kind::Request => pool
                .lease(&holder, |held| {
                    ia.addresses().next().is_none() || named(held)
                })
                .ok_or(STATUS_NO_ADDRS_AVAIL),
            Kind::Renew => pool
                .lease(&holder, |held| held.leased && named(held))
                .ok_or(STATUS_NO_BINDING),
            Kind::Release if pool.release(&holder, |held| held.leased && named(held)) => continue,
            // An Information-request has no IA.
            Kind::Release | Kind::InformationRequest => Err(STATUS_NO_BINDING),
        };
        match held {
            Ok(ip) => reply.ia_address(ia.iaid, timers, ip, cfg.lease_secs),
            Err(status) => reply.ia_status(ia.iaid, status),
        }
        issued |= held.is_ok() && request.kind != Kind::Solicit;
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
mod tests;
