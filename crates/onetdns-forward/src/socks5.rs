//! SOCKS5 client (RFC 1928) with user name and password authentication (RFC 1929), the way DoT and
//! DoH upstreams reach their server through a proxy such as Tor.

use std::hash::{Hash, Hasher};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use onetdns_core::{SecretBytes, SecretString};

use crate::connect::UpstreamTcp;
use crate::ForwardError;

const VERSION: u8 = 5;
const NO_AUTHENTICATION: u8 = 0x00;
const USERNAME_PASSWORD: u8 = 0x02;
const NO_ACCEPTABLE_METHODS: u8 = 0xff;
const USERNAME_PASSWORD_VERSION: u8 = 1;
const CONNECT: u8 = 1;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// Longest user name, password, or host name the protocol can carry, in bytes.
const MAX_FIELD_LEN: usize = 255;

/// A SOCKS5 proxy and the credentials it asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Proxy {
    addr: SocketAddr,
    credentials: Option<(String, SecretString)>,
}

/// Leaves the password out; values that compare equal still hash alike.
impl Hash for Socks5Proxy {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr.hash(state);
        self.credentials.as_ref().map(|(user, _)| user).hash(state);
    }
}

impl std::fmt::Display for Socks5Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "socks5://{}", self.addr)
    }
}

impl Socks5Proxy {
    pub fn new(addr: SocketAddr) -> Self {
        Socks5Proxy {
            addr,
            credentials: None,
        }
    }

    /// Each must be 1 to `MAX_FIELD_LEN` bytes; connecting fails otherwise.
    pub fn with_credentials(mut self, username: impl Into<String>, password: SecretString) -> Self {
        self.credentials = Some((username.into(), password));
        self
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn username(&self) -> Option<&str> {
        self.credentials.as_ref().map(|(user, _)| user.as_str())
    }

    fn error(&self, reason: &str) -> ForwardError {
        ForwardError::Io(format!("SOCKS5 proxy {} {reason}", self.addr))
    }
}

/// `host:port`, with an IPv6 address in brackets.
pub(crate) fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Opens a tunnel through `proxy` to `host` and `port`. An IP address goes in the request as an
/// address and anything else as a name, so the proxy resolves it and this machine never looks it
/// up.
pub(crate) fn connect(
    proxy: &Socks5Proxy,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<UpstreamTcp, ForwardError> {
    let result = open(proxy, host, port, deadline);
    if let Err(error) = &result {
        note_failure(proxy, host, port, error);
    }
    result
}

fn open(
    proxy: &Socks5Proxy,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<UpstreamTcp, ForwardError> {
    let request = connect_request(host, port)
        .ok_or_else(|| proxy.error("takes a host name of 1 to 255 bytes"))?;
    if proxy.credentials.as_ref().is_some_and(|(user, password)| {
        !(1..=MAX_FIELD_LEN).contains(&user.len()) || !(1..=MAX_FIELD_LEN).contains(&password.len())
    }) {
        return Err(proxy.error("takes a user name and a password of 1 to 255 bytes each"));
    }
    let mut tcp = crate::connect::connect_upstream(proxy.addr, deadline).map_err(crate::io_err)?;
    negotiate(&mut tcp, proxy)?;
    tcp.write_all(&request).map_err(crate::io_err)?;
    read_reply(&mut tcp, proxy)?;
    Ok(tcp)
}

fn negotiate<S: Read + Write>(stream: &mut S, proxy: &Socks5Proxy) -> Result<(), ForwardError> {
    // Offering only the configured method keeps a proxy from picking no authentication when
    // credentials were set.
    let method = match proxy.credentials {
        Some(_) => USERNAME_PASSWORD,
        None => NO_AUTHENTICATION,
    };
    stream
        .write_all(&[VERSION, 1, method])
        .map_err(crate::io_err)?;
    let mut choice = [0u8; 2];
    read_exact(stream, &mut choice, proxy)?;
    if choice[0] != VERSION {
        return Err(proxy.error("answered with something other than SOCKS5"));
    }
    match choice[1] {
        chosen if chosen == method => {}
        NO_ACCEPTABLE_METHODS if method == NO_AUTHENTICATION => {
            return Err(proxy.error("requires a user name and password"));
        }
        NO_ACCEPTABLE_METHODS => {
            return Err(proxy.error("does not accept user name and password authentication"));
        }
        _ => return Err(proxy.error("chose an authentication method that was not offered")),
    }
    if let Some((user, password)) = &proxy.credentials {
        authenticate(stream, proxy, user.as_bytes(), password.as_bytes())?;
    }
    Ok(())
}

fn authenticate<S: Read + Write>(
    stream: &mut S,
    proxy: &Socks5Proxy,
    user: &[u8],
    password: &[u8],
) -> Result<(), ForwardError> {
    let mut request = SecretBytes::new(Vec::with_capacity(3 + user.len() + password.len()));
    request.push(USERNAME_PASSWORD_VERSION);
    request.push(user.len() as u8);
    request.extend_from_slice(user);
    request.push(password.len() as u8);
    request.extend_from_slice(password);
    stream.write_all(&request).map_err(crate::io_err)?;
    let mut status = [0u8; 2];
    read_exact(stream, &mut status, proxy)?;
    // Only the status decides; the version byte is not checked.
    if status[1] != 0 {
        return Err(proxy.error("rejected the user name or password"));
    }
    Ok(())
}

/// None when the host name is empty or longer than the protocol can carry.
fn connect_request(host: &str, port: u16) -> Option<Vec<u8>> {
    let mut request = vec![VERSION, CONNECT, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(ATYP_IPV4);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(ATYP_IPV6);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let len = u8::try_from(host.len()).ok().filter(|len| *len > 0)?;
            request.push(ATYP_DOMAIN);
            request.push(len);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    Some(request)
}

/// Reads the whole reply, bound address included, so TLS starts on the tunnel's first byte.
fn read_reply<S: Read>(stream: &mut S, proxy: &Socks5Proxy) -> Result<(), ForwardError> {
    let mut head = [0u8; 4];
    read_exact(stream, &mut head, proxy)?;
    if head[0] != VERSION {
        return Err(proxy.error("answered with something other than SOCKS5"));
    }
    if head[1] != 0 {
        return Err(proxy.error(&format!(
            "refused the connection: {}",
            reply_reason(head[1])
        )));
    }
    let address_len = match head[3] {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact(stream, &mut len, proxy)?;
            usize::from(len[0])
        }
        _ => return Err(proxy.error("answered with an unknown address type")),
    };
    let mut bound = [0u8; MAX_FIELD_LEN + 2];
    read_exact(stream, &mut bound[..address_len + 2], proxy)
}

fn reply_reason(code: u8) -> String {
    match code {
        1 => "general failure".into(),
        2 => "not allowed by its rules".into(),
        3 => "network unreachable".into(),
        4 => "host unreachable".into(),
        5 => "the destination refused the connection".into(),
        6 => "TTL expired".into(),
        7 => "command not supported".into(),
        8 => "address type not supported".into(),
        code => format!("reply code {code}"),
    }
}

fn read_exact<S: Read>(
    stream: &mut S,
    buf: &mut [u8],
    proxy: &Socks5Proxy,
) -> Result<(), ForwardError> {
    stream.read_exact(buf).map_err(|error| {
        if error.kind() == ErrorKind::UnexpectedEof {
            proxy.error("closed the connection")
        } else {
            crate::io_err(error)
        }
    })
}

/// Logs power-of-two occurrences, since a dead proxy fails every query.
fn note_failure(proxy: &Socks5Proxy, host: &str, port: u16, error: &ForwardError) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "forward.proxy_failed", proxy = %proxy, target = %host_port(host, port), count = count, %error, "Could not reach the upstream DNS server through the SOCKS5 proxy");
    }
}

#[cfg(test)]
#[path = "../tests/unit/socks5.rs"]
mod tests;
