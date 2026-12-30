//! Builds DHCP, RA and PXE services from config, and syncs leases with the control API and the
//! cluster.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use onetdns_config::Config;
use onetdns_control::ChangeError;
use onetdns_core::fs::read_text_limited;
use onetdns_core::mac::MacText;
use onetdns_core::{from_hex, MutexExt};
use onetdns_edge::dnr::Instance;
use onetdns_edge::{dhcp, dhcp6, ra, tftp};

use crate::atomic_file::atomic_write;
use crate::threads::{JobGroup, JobGroupLock, Sleeper};
use crate::{os::mac, transport::dnr};

mod lease_sync;
pub(crate) use lease_sync::{apply_lease_sync, lease_sync_restart};

/// Converts the shared DHCP lease lifetime to the 32-bit value both wire formats carry, without
/// loss.
fn wire_dhcp_lease_secs(value: u64) -> Result<u32, String> {
    let value = u32::try_from(value).map_err(|_| {
        "dhcp_lease_secs must not exceed 4294967295 seconds, the DHCP wire limit".to_string()
    })?;
    if value == 0 {
        return Err("dhcp_lease_secs must be at least 1 second".to_string());
    }
    Ok(value)
}

pub(crate) fn build_dhcp_config(cfg: &Config) -> Result<dhcp::DhcpConfig, String> {
    use std::net::Ipv4Addr;
    let p = |o: &Option<String>, name: &str| -> Result<Ipv4Addr, String> {
        o.as_deref()
            .ok_or_else(|| format!("{name} is required"))?
            .parse()
            .map_err(|_| format!("{name} is malformed"))
    };
    let opt = |o: &Option<String>, name: &str, default: Ipv4Addr| -> Result<Ipv4Addr, String> {
        match o.as_deref() {
            None => Ok(default),
            Some(s) => s.parse().map_err(|_| format!("{name} is malformed")),
        }
    };
    let server_ip = p(&cfg.dhcp_server_ip, "dhcp_server_ip")?;
    let range_start = p(&cfg.dhcp_range_start, "dhcp_range_start")?;
    let range_end = p(&cfg.dhcp_range_end, "dhcp_range_end")?;
    let subnet_mask = opt(
        &cfg.dhcp_subnet_mask,
        "dhcp_subnet_mask",
        Ipv4Addr::new(255, 255, 255, 0),
    )?;
    let router = opt(&cfg.dhcp_router, "dhcp_router", server_ip)?;

    if u32::from(range_start) > u32::from(range_end) {
        return Err("dhcp_range_start must be less than or equal to dhcp_range_end".to_string());
    }
    let mask = u32::from(subnet_mask);

    let inv = !mask;
    if mask == 0 || (inv & inv.wrapping_add(1)) != 0 {
        return Err("dhcp_subnet_mask must be a valid netmask with contiguous bits".to_string());
    }
    let net = u32::from(server_ip) & mask;
    let bcast = net | inv;
    let in_subnet = |ip: Ipv4Addr| (u32::from(ip) & mask) == net;
    for (ip, name) in [
        (range_start, "dhcp_range_start"),
        (range_end, "dhcp_range_end"),
    ] {
        if !in_subnet(ip) {
            return Err(format!(
                "{name} is not in the DHCP server subnet ({})",
                Ipv4Addr::from(net)
            ));
        }
        let v = u32::from(ip);
        if v == net || v == bcast {
            return Err(format!("{name} is the network or broadcast address"));
        }
    }
    if !in_subnet(router) {
        return Err("dhcp_router is not in the DHCP server subnet".to_string());
    }
    let in_range = |ip: Ipv4Addr| {
        let value = u32::from(ip);
        value >= u32::from(range_start) && value <= u32::from(range_end)
    };
    for (ip, name) in [(server_ip, "dhcp_server_ip"), (router, "dhcp_router")] {
        if in_range(ip) {
            return Err(format!("{name} cannot be inside the DHCP dynamic range"));
        }
    }
    let static_file = cfg.dhcp_static_file.as_ref().map(std::path::PathBuf::from);
    if let Some(path) = &static_file {
        dhcp::read_reservations(path)?;
    }
    let dns: Vec<Ipv4Addr> = if cfg.dhcp_dns.is_empty() {
        vec![server_ip]
    } else {
        let mut out = Vec::with_capacity(cfg.dhcp_dns.len());
        for s in &cfg.dhcp_dns {
            out.push(
                s.parse()
                    .map_err(|_| format!("dhcp_dns needs valid IPv4 addresses: {s}"))?,
            );
        }
        out
    };
    let dnr = dnr_instances(cfg, &dns)?
        .iter()
        .filter_map(Instance::dhcp4)
        .collect();
    Ok(dhcp::DhcpConfig {
        server_ip,
        range_start,
        range_end,
        subnet_mask,
        router,
        dns,
        lease_secs: wire_dhcp_lease_secs(cfg.dhcp_lease_secs)?,
        tftp_server: cfg.dhcp_tftp_server.as_deref().and_then(|s| s.parse().ok()),
        boot_file: cfg.dhcp_boot_file.clone(),
        domain_name: (!cfg.dhcp_local_domain.is_empty())
            .then(|| cfg.dhcp_local_domain.trim_end_matches('.').to_string()),
        dnr,
        lease_file: cfg.dhcp_lease_file.as_ref().map(std::path::PathBuf::from),
        static_file,
    })
}

/// DNR instances for the DNS servers a service hands out; none without `ddr_name`.
fn dnr_instances<A>(cfg: &Config, dns: &[A]) -> Result<Vec<Instance<A>>, String>
where
    A: Copy + Into<std::net::IpAddr>,
{
    match dnr::Source::new(cfg) {
        Some(source) => source.instances(dns),
        None => Ok(Vec::new()),
    }
}

/// Fails without a readable `ra_prefix`; config validation already checks value ranges.
fn build_ra_config(cfg: &Config) -> Result<ra::RaConfig, String> {
    let missing = || "ra_enable needs ra_prefix, written like fd00:1::/64".to_string();
    let spec = cfg.ra_prefix.as_deref().ok_or_else(missing)?;
    let (addr_s, len_s) = spec.split_once('/').ok_or_else(missing)?;
    let prefix: std::net::Ipv6Addr = addr_s.trim().parse().map_err(|_| missing())?;
    let prefix_len: u8 = len_s
        .trim()
        .parse()
        .ok()
        .filter(|l| *l <= 128)
        .ok_or_else(missing)?;
    let dns: Vec<std::net::Ipv6Addr> = cfg
        .ra_dns
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|_| format!("ra_dns needs IPv6 addresses: {s}"))
        })
        .collect::<Result<_, _>>()?;
    Ok(ra::RaConfig {
        prefix,
        prefix_len,
        managed: cfg.ra_managed,
        other: cfg.ra_other,
        router_lifetime: cfg.ra_router_lifetime,
        valid_lifetime: 86_400,
        preferred_lifetime: 14_400,
        mtu: (cfg.ra_mtu != 0).then_some(cfg.ra_mtu),
        dnr: dnr_instances(cfg, &dns)?,
        dns,
        source_mac: None,
        interval: cfg.ra_interval,
        interface_index: cfg.ra_interface_index,
    })
}

/// May create the server identifier file; checks use `dhcp6_addresses` instead. A running pool
/// keeps its identifier.
fn build_dhcp6_config(
    cfg: &Config,
    pool: Option<&Mutex<dhcp6::Lease6Pool>>,
) -> Result<dhcp6::Dhcp6Config, String> {
    let (range_start, range_end, dns) = dhcp6_addresses(cfg)?;
    let dnr = dnr_instances(cfg, &dns)?
        .iter()
        .filter_map(Instance::dhcp6)
        .collect();
    let kept = pool.map(|pool| pool.lock_recover().server_duid().to_vec());
    Ok(dhcp6::Dhcp6Config {
        server_duid: load_or_create_server_duid6(cfg.dhcp6_lease_file.as_deref(), kept)?,
        range_start,
        range_end,
        dns,
        dnr,
        interface_index: cfg.dhcp6_interface_index,
        lease_secs: wire_dhcp_lease_secs(cfg.dhcp_lease_secs)?,
        lease_file: cfg.dhcp6_lease_file.as_ref().map(std::path::PathBuf::from),
    })
}

/// Range start, range end and DNS servers; touches no file. Fails on an unreadable address or an
/// inverted range.
#[allow(clippy::type_complexity)]
fn dhcp6_addresses(
    cfg: &Config,
) -> Result<
    (
        std::net::Ipv6Addr,
        std::net::Ipv6Addr,
        Vec<std::net::Ipv6Addr>,
    ),
    String,
> {
    use std::net::Ipv6Addr;
    let p = |o: &Option<String>, name: &str| -> Result<Ipv6Addr, String> {
        o.as_deref()
            .ok_or_else(|| format!("{name} is required"))?
            .parse()
            .map_err(|_| format!("{name} is malformed"))
    };
    let range_start = p(&cfg.dhcp6_range_start, "dhcp6_range_start")?;
    let range_end = p(&cfg.dhcp6_range_end, "dhcp6_range_end")?;
    if u128::from(range_start) > u128::from(range_end) {
        return Err(
            "`dhcp6_range_start` must be less than or equal to `dhcp6_range_end`".to_string(),
        );
    }
    let dns = cfg
        .dhcp6_dns
        .iter()
        .map(|s| {
            s.parse()
                .map_err(|_| format!("dhcp6_dns needs IPv6 addresses: {s}"))
        })
        .collect::<Result<Vec<Ipv6Addr>, String>>()?;
    Ok((range_start, range_end, dns))
}

/// Services sharing a state file would each replace what the others wrote.
fn distinct_state_files(cfg: &Config) -> Result<(), String> {
    let duid = cfg
        .dhcp6_lease_file
        .as_ref()
        .map(|file| format!("{file}.duid"));
    let ended = cfg
        .dhcp_lease_file
        .as_deref()
        .map(|file| dhcp::ended_file(file.as_ref()).display().to_string());
    let files = [
        (cfg.dhcp_enable, "dhcp_lease_file", &cfg.dhcp_lease_file),
        (cfg.dhcp_enable, "dhcp_static_file", &cfg.dhcp_static_file),
        (cfg.dhcp6_enable, "dhcp6_lease_file", &cfg.dhcp6_lease_file),
        (
            cfg.dhcp6_enable,
            "the .duid file of dhcp6_lease_file",
            &duid,
        ),
        (
            cfg.dhcp_enable,
            "the .ended file of dhcp_lease_file",
            &ended,
        ),
    ];
    let mut seen: Vec<(&str, std::path::PathBuf)> = Vec::with_capacity(files.len());
    for (_, key, path) in files.into_iter().filter(|(enabled, ..)| *enabled) {
        let Some(path) = path.as_deref().map(resolved_path) else {
            continue;
        };
        if let Some((other, _)) = seen.iter().find(|(_, earlier)| *earlier == path) {
            return Err(format!(
                "{other} and {key} name the same file: {}",
                path.display()
            ));
        }
        seen.push((key, path));
    }
    Ok(())
}

/// The file `path` names, so that two names for one file compare equal: resolved whole when it
/// exists, else its directory.
fn resolved_path(path: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(path);
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        match (std::fs::canonicalize(parent), path.file_name()) {
            (Ok(parent), Some(name)) => parent.join(name),
            _ => path.to_path_buf(),
        }
    })
}

/// Checks that enabled edge services can start, without creating files. For state files only the
/// directory is checked; without it DHCPv4 loses leases and DHCPv6 does not start.
pub(crate) fn edge_service_preflight(cfg: &Config) -> Result<(), String> {
    let parent_exists = |path: &Option<String>, key: &str| -> Result<(), String> {
        let Some(path) = path else { return Ok(()) };
        let parent = std::path::Path::new(path)
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        if parent.is_dir() {
            Ok(())
        } else {
            Err(format!(
                "The directory for {key} does not exist: {}",
                parent.display()
            ))
        }
    };
    if cfg.dhcp_enable {
        build_dhcp_config(cfg)?;
        parent_exists(&cfg.dhcp_lease_file, "dhcp_lease_file")?;
        parent_exists(&cfg.dhcp_static_file, "dhcp_static_file")?;
    }
    if cfg.dhcp6_enable {
        dhcp6_addresses(cfg)?;
        parent_exists(&cfg.dhcp6_lease_file, "dhcp6_lease_file")?;
    }
    distinct_state_files(cfg)?;
    if cfg.ra_enable {
        build_ra_config(cfg)?;
    }
    if cfg.tftp_enable {
        let root = cfg
            .tftp_root
            .as_deref()
            .ok_or("tftp_enable needs tftp_root")?;
        if !std::path::Path::new(root).is_dir() {
            return Err(format!("tftp_root directory does not exist: {root}"));
        }
        if onetdns_core::udp::bind((cfg.tftp_listen.ip(), 0)).is_err() {
            return Err(format!(
                "tftp_listen address {} is not an address of this machine",
                cfg.tftp_listen.ip()
            ));
        }
    }
    #[cfg(unix)]
    for (enabled, index, key) in [
        (cfg.ra_enable, cfg.ra_interface_index, "ra_interface_index"),
        (
            cfg.dhcp6_enable,
            cfg.dhcp6_interface_index,
            "dhcp6_interface_index",
        ),
    ] {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: `name` is IF_NAMESIZE bytes and if_indextoname writes only inside it.
        if enabled
            && index != 0
            && unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null()
        {
            return Err(format!("{key}: network interface {index} does not exist"));
        }
    }
    if cfg.dhcp_enable || cfg.dhcp6_enable {
        if let Some(path) = cfg.mac_vendor_db.as_deref() {
            if !std::path::Path::new(path).is_file() {
                return Err(format!("mac_vendor_db file does not exist: {path}"));
            }
        }
    }
    Ok(())
}

/// The hex this server writes for the longest DUID, and a line ending an editor may add.
const DUID_FILE_MAX: u64 = 2 * dhcp6::MAX_DUID_LEN as u64 + 2;

/// Clients recognize this server by its identifier, so the same one must survive restarts. A
/// running server keeps the one its leases were given under, `kept`, which moves with the lease
/// file.
fn load_or_create_server_duid6(
    lease_file: Option<&str>,
    kept: Option<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    let generate = || {
        let mut seed = [0u8; 6];
        onetdns_tls::sys::fill_random(&mut seed);
        dhcp6::make_server_duid(&seed)
    };
    let Some(lease_file) = lease_file else {
        return Ok(kept.unwrap_or_else(generate));
    };
    use std::io::ErrorKind;

    let path = std::path::PathBuf::from(format!("{lease_file}.duid"));
    let corrupted = match read_text_limited(&path, DUID_FILE_MAX) {
        Ok(text) => match from_hex(text.trim()).filter(|duid| dhcp6::valid_duid(duid)) {
            Some(saved) if kept.as_ref().is_none_or(|kept| *kept == saved) => return Ok(saved),
            Some(_) => false,
            None => true,
        },
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        // Too large or not text: corrupted like bad hex.
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::FileTooLarge | ErrorKind::InvalidData
            ) =>
        {
            true
        }
        Err(error) => {
            return Err(format!(
                "Could not read the DHCPv6 DUID file ({}): {error}",
                path.display()
            ));
        }
    };
    let duid = kept.unwrap_or_else(|| {
        if corrupted {
            onetdns_core::warn!(event = "dhcp6.duid_regenerated", path = %path.display(), "DHCPv6 DUID file was corrupted; created a new identifier");
        }
        generate()
    });
    atomic_write(&path, onetdns_core::to_hex(&duid).as_bytes()).map_err(|error| {
        format!(
            "Could not save the DHCPv6 DUID to a file ({}): {error}. DHCPv6 is not started because the server identifier could not be kept across restarts",
            path.display()
        )
    })?;
    Ok(duid)
}

/// Keeps finite leases and wire infinity apart in JSON.
fn lease_time_json(expiry: u64, now: u64) -> String {
    if expiry == u64::MAX {
        "\"expires\":null,\"remaining\":null,\"infinite\":true".to_string()
    } else {
        let remaining = expiry.saturating_sub(now);
        format!("\"expires\":{expiry},\"remaining\":{remaining},\"infinite\":false")
    }
}

pub(crate) fn leases_json(
    v4: Option<&Arc<Mutex<dhcp::LeasePool>>>,
    v6: Option<&Arc<Mutex<dhcp6::Lease6Pool>>>,
    vendor: &mac::VendorDb,
) -> String {
    use onetdns_core::MutexExt;
    let now = onetdns_core::unix_now();
    let esc = onetdns_core::json::escape;
    let (v4_running, v6_running) = (v4.is_some(), v6.is_some());
    // The pools answer clients while their leases are formatted.
    let v4 = v4.map_or_else(Vec::new, |pool| pool.lock_recover().snapshot());
    let v6 = v6.map_or_else(Vec::new, |pool| pool.lock_recover().snapshot());
    let v4_items: Vec<String> = v4
        .iter()
        .map(|l| {
            let identity = esc(&l.identity.to_text());
            let mac = MacText::new(l.mac);
            let vn = vendor.lookup(l.mac).map(esc).unwrap_or_else(|| "null".to_string());
            let random = vendor.is_random(l.mac);
            let host = l.hostname.as_deref().map(esc).unwrap_or_else(|| "null".to_string());
            let time = lease_time_json(l.expiry_unix, now);
            format!(
                "{{\"ip\":\"{}\",\"identity\":{identity},\"mac\":\"{mac}\",\"vendor\":{vn},\"random\":{random},\"hostname\":{host},{time}}}",
                l.ip
            )
        })
        .collect();
    let v6_items: Vec<String> = v6
        .iter()
        .map(|l| {
            let duid = onetdns_core::to_hex(&l.duid);
            let iaid = onetdns_core::to_hex(&l.iaid);
            let time = lease_time_json(l.expiry_unix, now);
            format!(
                "{{\"ip\":\"{}\",\"duid\":\"{duid}\",\"iaid\":\"{iaid}\",{time}}}",
                l.ip
            )
        })
        .collect();
    format!(
        "{{\"v4_running\":{v4_running},\"v6_running\":{v6_running},\"v4\":[{}],\"v6\":[{}]}}",
        v4_items.join(","),
        v6_items.join(",")
    )
}

/// Static reservations, and whether one can be added now. Reservations live only in the running
/// DHCPv4 pool; returning just an empty list without a pool would not tell no reservations from
/// nowhere to put one, so the dashboard would take input it cannot store and fail on submit.
pub(crate) fn static_reservations_json(pool: Option<&Arc<Mutex<dhcp::LeasePool>>>) -> String {
    use onetdns_core::MutexExt;
    let Some(pool) = pool else {
        return "{\"available\":false,\"reservations\":[]}".to_string();
    };
    let esc = onetdns_core::json::escape;
    let reservations = pool.lock_recover().reservations();
    let items: Vec<String> = reservations
        .iter()
        .map(|r| {
            let identity = esc(&r.identity.to_text());
            let host = r
                .hostname
                .as_deref()
                .map(esc)
                .unwrap_or_else(|| "null".to_string());
            format!(
                "{{\"ip\":\"{}\",\"identity\":{identity},\"hostname\":{host}}}",
                r.ip
            )
        })
        .collect();
    format!(
        "{{\"available\":true,\"reservations\":[{}]}}",
        items.join(",")
    )
}

/// The static file is written under the pool lock, so no client gets an assignment that is not
/// saved, and other clients' leases on its address end only once it is.
pub(crate) fn apply_static_add(
    pool: &Arc<Mutex<dhcp::LeasePool>>,
    body: &str,
) -> Result<String, ChangeError> {
    use onetdns_core::MutexExt;
    let j =
        onetdns_core::json::parse(body).map_err(|e| format!("Invalid JSON request body: {e}"))?;
    let identity_s = j
        .get("identity")
        .and_then(|v| v.as_str())
        .ok_or("identity is required")?;
    let ip_s = j
        .get("ip")
        .and_then(|v| v.as_str())
        .ok_or("ip is required")?;
    let hostname = j.get("hostname").and_then(|v| v.as_str()).map(String::from);
    let identity = dhcp::ClientIdentity::from_text(identity_s)
        .ok_or("identity must be mac:<12 hex digits> or id:<4 to 510 hex digits>")?;
    let ip: std::net::Ipv4Addr = ip_s.parse().map_err(|_| "ip is malformed")?;
    let mut locked = pool.lock_recover();
    let save = locked.add_reservation(identity.clone(), u32::from(ip), hostname)?;
    locked.write_or_undo(save).map_err(unchanged)?;
    locked.reclaim_reserved_address(&identity);
    drop(locked);
    dhcp::save_unlocked(pool);
    Ok(format!(
        "{{\"added\":true,\"identity\":{},\"ip\":\"{ip}\"}}",
        onetdns_core::json::escape(identity_s)
    ))
}

pub(crate) fn apply_static_remove(
    pool: &Arc<Mutex<dhcp::LeasePool>>,
    identity_s: &str,
) -> Result<String, ChangeError> {
    use onetdns_core::MutexExt;
    let identity = dhcp::ClientIdentity::from_text(identity_s)
        .ok_or("identity must be mac:<12 hex digits> or id:<4 to 510 hex digits>")?;
    let mut locked = pool.lock_recover();
    let save = locked
        .remove_reservation(&identity)
        .map_err(ChangeError::Failed)?
        .ok_or_else(|| {
            ChangeError::Missing(format!(
                "No static assignment for this client identifier: {identity_s}"
            ))
        })?;
    locked.write_or_undo(save).map_err(unchanged)?;
    Ok(format!(
        "{{\"removed\":true,\"identity\":{}}}",
        onetdns_core::json::escape(identity_s)
    ))
}

fn unchanged(error: String) -> ChangeError {
    ChangeError::Failed(format!("{error}. Nothing was changed"))
}

/// One key per enabled service. Any setting change alters the key, which restarts that service;
/// an unchanged key leaves it running.
pub(crate) fn edge_service_keys(cfg: &Config) -> Vec<String> {
    let dnr = dnr::Source::new(cfg);
    let mut keys = Vec::new();
    if cfg.dhcp_enable {
        keys.push(format!(
            "dhcp4:{:?}:{:?}:{:?}:{:?}:{:?}:{:?}:{}:{:?}:{:?}:{:?}:{:?}:{:?}:{dnr:?}",
            cfg.dhcp_server_ip,
            cfg.dhcp_range_start,
            cfg.dhcp_range_end,
            cfg.dhcp_subnet_mask,
            cfg.dhcp_router,
            cfg.dhcp_dns,
            cfg.dhcp_lease_secs,
            cfg.dhcp_tftp_server,
            cfg.dhcp_boot_file,
            cfg.dhcp_lease_file,
            cfg.dhcp_static_file,
            cfg.dhcp_local_domain,
        ));
    }
    if cfg.tftp_enable {
        keys.push(format!(
            "tftp:{:?}:{}:{:?}:{}:{:?}:{}",
            cfg.tftp_root,
            cfg.tftp_listen,
            cfg.tftp_read_allow,
            cfg.tftp_writable,
            cfg.tftp_write_allow,
            cfg.tftp_allow_overwrite,
        ));
    }
    if cfg.ra_enable {
        keys.push(format!(
            "ra:{:?}:{}:{}:{}:{}:{}:{:?}:{:?}:{dnr:?}",
            cfg.ra_prefix,
            cfg.ra_managed,
            cfg.ra_other,
            cfg.ra_router_lifetime,
            cfg.ra_interval,
            cfg.ra_mtu,
            cfg.ra_interface_index,
            cfg.ra_dns,
        ));
    }
    if cfg.dhcp6_enable {
        keys.push(format!(
            "dhcp6:{:?}:{:?}:{:?}:{}:{}:{:?}:{dnr:?}",
            cfg.dhcp6_range_start,
            cfg.dhcp6_range_end,
            cfg.dhcp6_dns,
            cfg.dhcp6_interface_index,
            cfg.dhcp_lease_secs,
            cfg.dhcp6_lease_file,
        ));
    }
    keys
}

/// [`reconcile_edge_services`] for the edge part of what only one process runs. A kept DHCP pool
/// whose service is stopped lends its lease file first: the part may come back from a successor
/// that leased addresses from it.
pub(crate) fn start_edge_services(
    cfg: &Config,
    services: &JobGroup,
    dhcp_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    dhcp6_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
    mac_cache: &crate::os::mac::MacCache,
) -> Result<(), String> {
    let wanted = edge_service_keys(cfg);
    let running = services.lock();
    let stopped = |kind: &str| {
        !wanted
            .iter()
            .any(|key| key.starts_with(kind) && running.contains(key))
    };
    let (dhcp_stopped, dhcp6_stopped) = (stopped("dhcp4:"), stopped("dhcp6:"));
    drop(running);
    let kept = dhcp_slot.lock_recover().clone();
    if let Some(pool) = kept.filter(|_| dhcp_stopped) {
        pool.lock_recover().lend_lease_file();
    }
    let kept = dhcp6_slot.lock_recover().clone();
    if let Some(pool) = kept.filter(|_| dhcp6_stopped) {
        pool.lock_recover().lend_lease_file();
    }
    let announce = Arc::new(AtomicBool::new(true));
    reconcile_edge_services(cfg, services, dhcp_slot, dhcp6_slot, mac_cache, &announce)
}

/// Fails without stopping anything when the config is invalid. A service that cannot start leaves
/// the others to start, and the call fails naming each; the caller undoes it with an
/// [`EdgeRollback`] kept before. A port is never reopened before the previous thread ends, and a
/// pool that stays enabled is kept, so the control API and the DNS layer see the same pool. Router
/// advertisements it starts send nothing before `announce` is set.
pub(crate) fn reconcile_edge_services(
    cfg: &Config,
    services: &JobGroup,
    dhcp_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    dhcp6_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
    mac_cache: &crate::os::mac::MacCache,
    announce: &Arc<AtomicBool>,
) -> Result<(), String> {
    let wanted = edge_service_keys(cfg);
    let mut running = services.lock();
    let starting: Vec<&String> = wanted.iter().filter(|key| !running.contains(key)).collect();
    for key in &starting {
        match key.split(':').next().unwrap_or("") {
            "dhcp4" => {
                build_dhcp_config(cfg)?;
            }
            "tftp" => {
                cfg.tftp_root
                    .as_deref()
                    .ok_or("tftp_enable needs tftp_root")?;
            }
            "ra" => {
                build_ra_config(cfg)?;
            }
            "dhcp6" => {
                dhcp6_addresses(cfg)?;
            }
            _ => {}
        }
    }

    for key in running.stop_where(|key| !wanted.iter().any(|want| want == key)) {
        running.join(&key);
        onetdns_core::info!(
            event = "edge.service_retired",
            service = %key.split(':').next().unwrap_or(&key),
            "Stopped edge services that were removed or changed in the configuration"
        );
    }
    if !wanted.iter().any(|key| key.starts_with("dhcp4:")) {
        mac_cache.follow_leases(None);
        *dhcp_slot.lock_recover() = None;
    }
    if !wanted.iter().any(|key| key.starts_with("dhcp6:")) {
        *dhcp6_slot.lock_recover() = None;
    }
    start_missing(&mut running, wanted, |kind, stop| {
        start_edge_service(kind, cfg, dhcp_slot, dhcp6_slot, mac_cache, stop, announce)
    })
}

/// What a change of the edge services can take away, to put back when it is undone: the lease
/// pools, which the DNS layer and the control API go on reading, and the static assignments a new
/// static file replaces.
pub(crate) struct EdgeRollback {
    dhcp: Option<(Arc<Mutex<dhcp::LeasePool>>, dhcp::KeptReservations)>,
    dhcp6: Option<Arc<Mutex<dhcp6::Lease6Pool>>>,
}

impl EdgeRollback {
    pub(crate) fn keep(
        dhcp_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
        dhcp6_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
    ) -> Self {
        let dhcp = dhcp_slot.lock_recover().clone().map(|pool| {
            let reservations = pool.lock_recover().kept_reservations();
            (pool, reservations)
        });
        Self {
            dhcp,
            dhcp6: dhcp6_slot.lock_recover().clone(),
        }
    }

    /// Puts back what was kept, then runs the services of `previous` with it.
    pub(crate) fn undo(
        self,
        previous: &Config,
        services: &JobGroup,
        dhcp_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
        dhcp6_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
        mac_cache: &crate::os::mac::MacCache,
    ) -> Result<(), String> {
        if let Some((pool, reservations)) = self.dhcp {
            pool.lock_recover().restore_reservations(reservations);
            dhcp_slot.lock_recover().get_or_insert(pool);
        }
        if let Some(pool) = self.dhcp6 {
            dhcp6_slot.lock_recover().get_or_insert(pool);
        }
        let announce = Arc::new(AtomicBool::new(true));
        reconcile_edge_services(
            previous, services, dhcp_slot, dhcp6_slot, mac_cache, &announce,
        )
    }
}

/// Starts each service of `wanted` that is not running. One that fails leaves the rest to start;
/// their errors come back together.
fn start_missing(
    running: &mut JobGroupLock<'_>,
    wanted: Vec<String>,
    mut start: impl FnMut(&str, &Arc<AtomicBool>) -> Result<Option<JoinHandle<()>>, String>,
) -> Result<(), String> {
    let mut failed = Vec::new();
    for key in wanted {
        if running.contains(&key) {
            continue;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let kind = key.split(':').next().unwrap_or("");
        match start(kind, &stop) {
            Ok(Some(thread)) => {
                running.keep(&key, thread);
                onetdns_core::info!(event = "edge.service_started", service = %kind, "Started edge service");
                running.register(key, stop);
            }
            Ok(None) => {}
            Err(error) => failed.push(error),
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("; "))
    }
}

fn start_tftp(cfg: &Config, root: &str, stop: Arc<AtomicBool>) -> std::io::Result<JoinHandle<()>> {
    let server = tftp::Server::open(
        std::path::Path::new(root),
        cfg.tftp_listen,
        cfg.tftp_read_allow.clone(),
        cfg.tftp_writable,
        cfg.tftp_write_allow.clone(),
        cfg.tftp_allow_overwrite,
    )?;
    let thread = std::thread::Builder::new().name("tftp".into());
    thread.spawn(move || {
        let _sleeper = Sleeper::polling(server.waker(), &[&stop]);
        server.run(&stop);
    })
}

/// `None` when the service has nothing to do.
fn start_edge_service(
    kind: &str,
    cfg: &Config,
    dhcp_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp::LeasePool>>>>>,
    dhcp6_slot: &Arc<Mutex<Option<Arc<Mutex<dhcp6::Lease6Pool>>>>>,
    mac_cache: &crate::os::mac::MacCache,
    stop: &Arc<AtomicBool>,
    announce: &Arc<AtomicBool>,
) -> Result<Option<JoinHandle<()>>, String> {
    let thread = match kind {
        "dhcp4" => {
            let dc = build_dhcp_config(cfg)?;
            let existing = dhcp_slot.lock_recover().clone();
            let pool = match existing {
                Some(pool) => {
                    let save = pool.lock_recover().reconfigure(&dc)?;
                    dhcp::save_unlocked(&pool);
                    save.write_or_warn();
                    pool
                }
                None => {
                    let pool = Arc::new(Mutex::new(dhcp::LeasePool::new(&dc)));
                    *dhcp_slot.lock_recover() = Some(pool.clone());
                    pool
                }
            };
            mac_cache.follow_leases(Some(pool.lock_recover().holders()));
            dhcp::spawn_dhcp(dc, 67, pool, stop.clone()).map_err(|error| {
                format!("Could not open the DHCP listening address; check permission for UDP port 67: {error}")
            })?
        }
        "tftp" => {
            let root = cfg
                .tftp_root
                .as_deref()
                .ok_or("tftp_enable needs tftp_root")?;
            start_tftp(cfg, root, stop.clone())
                .map_err(|error| format!("Could not open the TFTP listening address: {error}"))?
        }
        "ra" => {
            return ra::spawn_ra(build_ra_config(cfg)?, stop.clone(), announce.clone())
                .map_err(|error| format!("Could not start IPv6 router advertisements: {error}"));
        }
        "dhcp6" => {
            let existing = dhcp6_slot.lock_recover().clone();
            let dc = build_dhcp6_config(cfg, existing.as_deref())?;
            let pool = match existing {
                Some(pool) => {
                    pool.lock_recover().reconfigure(&dc)?;
                    dhcp6::save_unlocked(&pool);
                    pool
                }
                None => Arc::new(Mutex::new(dhcp6::Lease6Pool::new(&dc))),
            };
            let thread = dhcp6::spawn_dhcp6(dc, 547, pool.clone(), stop.clone()).map_err(|error| {
                format!("Could not open UDP port 547 for DHCPv6 or join the ff02::1:2 multicast group; check dhcp6_interface_index and port permissions: {error}")
            })?;
            *dhcp6_slot.lock_recover() = Some(pool);
            thread
        }
        _ => return Ok(None),
    };
    Ok(Some(thread))
}

#[cfg(test)]
#[path = "../tests/unit/edge/testing.rs"]
mod testing;

#[cfg(test)]
#[path = "../tests/unit/edge.rs"]
mod tests;
