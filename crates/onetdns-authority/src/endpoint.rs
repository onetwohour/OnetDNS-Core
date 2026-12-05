//! Database server addresses: host and port, and the loopback rule for unencrypted SQL.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Handles bracketed IPv6 first, and takes a port only when there is exactly one colon, so colons
/// inside an address are not read as a port separator. None for port 0 or an empty host.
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

/// Accepts only localhost or an IP literal: resolving a name needs DNS, which could be this server,
/// a loop at startup. Rejects anything but loopback: the mysql and postgres backends speak without
/// TLS, so a remote target would carry credentials and zone data in the clear.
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
mod tests {
    use super::*;

    #[test]
    /// Resolving it would loop at startup.
    fn plaintext_sql_endpoint_never_uses_hostname_dns() {
        assert_eq!(
            loopback_socket_addr("localhost", 3306, "SQL").unwrap(),
            "127.0.0.1:3306".parse().unwrap()
        );
        assert_eq!(
            loopback_socket_addr("::1", 5432, "SQL").unwrap(),
            "[::1]:5432".parse().unwrap()
        );
        assert!(loopback_socket_addr("db.example", 5432, "SQL").is_err());
        assert!(loopback_socket_addr("192.0.2.10", 5432, "SQL").is_err());
    }

    #[test]
    fn sql_authority_parser_handles_bracketed_ipv6() {
        assert_eq!(
            split_host_port("[::1]:6543", 5432),
            Some(("::1".to_string(), 6543))
        );
        assert_eq!(
            split_host_port("[::1]", 5432),
            Some(("::1".to_string(), 5432))
        );
        assert!(split_host_port("[::1]junk", 5432).is_none());
        assert!(split_host_port("localhost:0", 5432).is_none());
    }
}
