use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::signal::Signal;
use onetdns_core::tcp::{DeadlineTcp, SUSPECT_AFTER};

pub(super) struct UrlForm {
    pub(super) schemes: [&'static str; 2],
    pub(super) port: u16,
    pub(super) user: &'static str,
    pub(super) database: &'static str,
}

pub(super) struct DbUrl {
    pub(super) user: String,
    pub(super) password: onetdns_core::SecretString,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) database: String,
}

impl DbUrl {
    pub(super) fn parse(url: &str, form: &UrlForm) -> Option<DbUrl> {
        let rest = form
            .schemes
            .iter()
            .find_map(|scheme| url.strip_prefix(scheme)?.strip_prefix("://"))?;
        let (credentials, rest) = onetdns_core::split_url_credentials(rest);
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let database = percent_decode(path.find(['?', '&']).map_or(path, |end| &path[..end]));
        let (user, password) = match credentials {
            Some(credentials) => {
                let (user, password) = credentials.split_once(':').unwrap_or((credentials, ""));
                (percent_decode(user), percent_decode(password))
            }
            None => (form.user.to_string(), String::new()),
        };
        let (host, port) = split_host_port(authority, form.port)?;
        Some(DbUrl {
            user,
            password: password.into(),
            host,
            port,
            database: if database.is_empty() {
                form.database.to_string()
            } else {
                database
            },
        })
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |at: usize| bytes.get(at).and_then(|&b| char::from(b).to_digit(16));
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                at += 3;
            }
            (byte, ..) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed.find(']')?;
        let host = bracketed[..end].to_string();
        let suffix = &bracketed[end + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else {
            suffix.strip_prefix(':')?.parse().ok()?
        };
        return (port != 0).then_some((host, port));
    }
    if authority.matches(':').count() == 1 {
        let (host, port) = authority.rsplit_once(':')?;
        let port = port.parse().ok()?;
        return (!host.is_empty() && port != 0).then_some((host.to_string(), port));
    }
    (!authority.is_empty()).then_some((authority.to_string(), default_port))
}

pub(super) fn connect(
    host: &str,
    port: u16,
    backend: &str,
    stop: Option<Arc<Signal>>,
) -> Result<DeadlineTcp, String> {
    let addr = loopback_socket_addr(host, port, backend)?;
    let mut stream = DeadlineTcp::connect(addr, Instant::now() + SUSPECT_AFTER, stop)
        .map_err(|error| error.to_string())?;
    stream.set_deadline(None);
    Ok(stream.silent_for(SUSPECT_AFTER))
}

/// Only loopback, since there is no TLS, and no names, since this server may resolve them.
pub(super) fn loopback_socket_addr(
    host: &str,
    port: u16,
    backend: &str,
) -> Result<SocketAddr, String> {
    let ip = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        host.parse::<IpAddr>().map_err(|_| {
            format!(
                "Host names cannot be used for an unencrypted connection to the {backend} authoritative DNS store; use `localhost` or a loopback IP address"
            )
        })?
    };
    if !ip.is_loopback() {
        return Err(format!(
            "The {backend} authoritative DNS store can be reached unencrypted only on the local machine; configure a TLS proxy to use a remote database"
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
#[path = "../tests/unit/endpoint.rs"]
mod tests;
