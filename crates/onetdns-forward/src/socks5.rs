use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use onetdns_core::SecretString;
use zeroize::Zeroize;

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

/// The protocol gives these one length byte.
const MAX_FIELD_LEN: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Proxy {
    addr: SocketAddr,
    credentials: Option<(String, SecretString)>,
}

/// Without the password; values that compare equal still hash alike.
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

pub(crate) fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) struct Tunnel {
    proxy: Arc<Socks5Proxy>,
    request: Vec<u8>,
    awaited: Awaited,
    heard: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaited {
    Method,
    Permission,
    Connection,
}

impl Tunnel {
    /// A name goes to the proxy as it is, and this machine never looks it up.
    pub(crate) fn to(
        host: &str,
        port: u16,
        proxy: &Arc<Socks5Proxy>,
    ) -> Result<Self, ForwardError> {
        let request = connect_request(host, port)
            .ok_or_else(|| proxy.error("takes a host name of 1 to 255 bytes"))?;
        let fits = |len: usize| (1..=MAX_FIELD_LEN).contains(&len);
        let credentials = proxy.credentials.as_ref();
        if credentials.is_some_and(|(user, password)| !fits(user.len()) || !fits(password.len())) {
            return Err(proxy.error("takes a user name and a password of 1 to 255 bytes each"));
        }
        Ok(Tunnel {
            proxy: proxy.clone(),
            request,
            awaited: Awaited::Method,
            heard: Vec::new(),
        })
    }

    /// Offering one method keeps a proxy from picking no authentication.
    fn method(&self) -> u8 {
        match self.proxy.credentials {
            Some(_) => USERNAME_PASSWORD,
            None => NO_AUTHENTICATION,
        }
    }

    pub(crate) fn begin(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[VERSION, 1, self.method()]);
    }

    /// The server behind the proxy says nothing before this side has.
    pub(crate) fn receive(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<bool, ForwardError> {
        self.heard.extend_from_slice(data);
        let Some(len) = self.reply_len()? else {
            return Ok(false);
        };
        if self.heard.len() < len {
            return Ok(false);
        }
        if self.heard.len() > len {
            return Err(self.proxy.error("sent more than one reply to a request"));
        }
        match self.awaited {
            Awaited::Method if self.method() == USERNAME_PASSWORD => {
                self.authenticate(out);
                self.awaited = Awaited::Permission;
            }
            Awaited::Method | Awaited::Permission => {
                out.zeroize();
                out.extend_from_slice(&self.request);
                self.awaited = Awaited::Connection;
            }
            Awaited::Connection => return Ok(true),
        }
        self.heard.clear();
        Ok(false)
    }

    /// Reserved first, or growing would leave a copy of the password behind.
    fn authenticate(&self, out: &mut Vec<u8>) {
        if let Some((user, password)) = &self.proxy.credentials {
            out.reserve_exact(3 + user.len() + password.len());
            out.extend_from_slice(&[USERNAME_PASSWORD_VERSION, user.len() as u8]);
            out.extend_from_slice(user.as_bytes());
            out.push(password.len() as u8);
            out.extend_from_slice(password.as_bytes());
        }
    }

    fn reply_len(&self) -> Result<Option<usize>, ForwardError> {
        let refused = |reason: &str| Err(self.proxy.error(reason));
        match (self.awaited, &self.heard[..]) {
            (Awaited::Method | Awaited::Connection, &[version, ..]) if version != VERSION => {
                refused("answered with something other than SOCKS5")
            }
            (Awaited::Method, &[_, method, ..]) if method == self.method() => Ok(Some(2)),
            (Awaited::Method, &[_, NO_ACCEPTABLE_METHODS, ..]) => {
                refused(if self.method() == NO_AUTHENTICATION {
                    "requires a user name and password"
                } else {
                    "does not accept user name and password authentication"
                })
            }
            (Awaited::Method, &[_, _, ..]) => {
                refused("chose an authentication method that was not offered")
            }
            (Awaited::Permission, &[_, 0, ..]) => Ok(Some(2)),
            (Awaited::Permission, &[_, _, ..]) => refused("rejected the user name or password"),
            (Awaited::Connection, &[_, 0, _, ATYP_IPV4, ..]) => Ok(Some(4 + 4 + 2)),
            (Awaited::Connection, &[_, 0, _, ATYP_IPV6, ..]) => Ok(Some(4 + 16 + 2)),
            (Awaited::Connection, &[_, 0, _, ATYP_DOMAIN, len, ..]) => {
                Ok(Some(5 + usize::from(len) + 2))
            }
            (Awaited::Connection, &[_, 0, _, ATYP_DOMAIN]) => Ok(None),
            (Awaited::Connection, &[_, 0, _, _, ..]) => {
                refused("answered with an unknown address type")
            }
            (Awaited::Connection, &[_, code, ..]) if code != 0 => {
                refused(&format!("refused the connection: {}", reply_reason(code)))
            }
            _ => Ok(None),
        }
    }

    pub(crate) fn closed(&self) -> ForwardError {
        self.proxy.error("closed the connection")
    }
}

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

#[cfg(test)]
#[path = "../tests/unit/socks5.rs"]
mod tests;
