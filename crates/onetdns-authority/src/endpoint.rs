//! Database server addresses: connection URLs, host and port, and the loopback rule for
//! unencrypted SQL.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// How a SQL backend's URL is written, and what a part left out means.
pub(super) struct UrlForm {
    pub(super) schemes: [&'static str; 2],
    pub(super) port: u16,
    pub(super) user: &'static str,
    /// Empty leaves it to the server.
    pub(super) database: &'static str,
}

/// A `scheme://user:password@host:port/database` URL. User, password and database are
/// percent-decoded as in any URL, so each can hold any character.
pub(super) struct DbUrl {
    pub(super) user: String,
    pub(super) password: onetdns_core::SecretString,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) database: String,
}

impl DbUrl {
    /// `None` for another scheme, or a host and port that do not parse.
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

/// A `%` without two hex digits after it stays as written.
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
    /// Otherwise a password could not hold a '/', a user name a ':', or either a '%' meant as is.
    fn url_credentials_and_database_are_percent_decoded() {
        const FORM: UrlForm = UrlForm {
            schemes: ["mysql", "mariadb"],
            port: 3306,
            user: "root",
            database: "",
        };
        let url = DbUrl::parse(
            "mysql://d%3Ans:a%2Fb%25c%zz@127.0.0.1:3307/zone%20db?ssl=0",
            &FORM,
        )
        .unwrap();
        assert_eq!(url.user, "d:ns");
        assert_eq!(url.password.as_str(), "a/b%c%zz");
        assert_eq!((url.host.as_str(), url.port), ("127.0.0.1", 3307));
        assert_eq!(url.database, "zone db");

        let bare = DbUrl::parse("mariadb://localhost", &FORM).unwrap();
        assert_eq!(
            (bare.user.as_str(), bare.password.as_str(), bare.port),
            ("root", "", 3306)
        );
        assert_eq!(bare.database, "");
        assert!(DbUrl::parse("postgres://localhost", &FORM).is_none());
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
