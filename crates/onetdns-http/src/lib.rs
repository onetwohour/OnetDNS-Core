//! HTTP/1.1 client for the requests this server sends itself.
//! Host names are never resolved through the operating system: this server may be that
//! machine's DNS, so the caller passes a resolver. Ambiguous response framing is rejected, so
//! this client and a middlebox cannot split one response differently.

mod response;
mod url;

use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Holder, Share};
use onetdns_core::signal::Signal;
use onetdns_core::tcp::{time_left, DeadlineTcp};
use onetdns_tls::{client_handshake, ClientConfig, TlsStream, TrustStore};

pub use response::{Body, Resp};
use url::{host_header, parse_url, resolve_redirect, same_origin, Scheme, Url};

/// Resolves host names; the operating system resolver may be this server itself. Gets the time the
/// request has left, or `Duration::MAX` for a request with no deadline, which only a resolver that
/// ends its own lookups can serve.
pub type HostResolver =
    Arc<dyn Fn(&str, Duration) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static>;

pub const STOPPED: &str = "Stopped because the DNS service is restarting or shutting down";

#[derive(Debug)]
pub enum HttpError {
    Url(String),
    Connect(String),
    Tls(String),
    Io(String),
    Protocol(String),
    /// The share that pays for the response was refused more memory.
    NoRoom,
    /// The signal passed to `Req::stop_on` was raised.
    Stopped,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Url(s) => write!(f, "Invalid URL: {s}"),
            HttpError::Connect(s) => write!(f, "Could not connect: {s}"),
            HttpError::Tls(s) => write!(f, "TLS error: {s}"),
            HttpError::Io(s) => write!(f, "I/O error: {s}"),
            HttpError::Protocol(s) => write!(f, "HTTP protocol error: {s}"),
            HttpError::NoRoom => f.write_str("Not enough memory is left for the response"),
            HttpError::Stopped => f.write_str(STOPPED),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<HttpError> for io::Error {
    fn from(error: HttpError) -> Self {
        io::Error::other(error)
    }
}

impl From<io::Error> for HttpError {
    fn from(error: io::Error) -> Self {
        error
            .downcast()
            .unwrap_or_else(|error| HttpError::Io(error.to_string()))
    }
}

/// `timeout` bounds the redirects, the response and reading its body together; `None` waits as
/// long as the server takes.
pub fn get(url: &str, timeout: Option<Duration>) -> Req {
    Req::new("GET", url, timeout)
}

pub fn post(url: &str, timeout: Option<Duration>) -> Req {
    Req::new("POST", url, timeout)
}

pub struct Req {
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timeout: Option<Duration>,
    deny_private_targets: bool,
    /// Without one, only IP-literal and localhost URLs work.
    resolver: Option<HostResolver>,
    stop: Option<Arc<Signal>>,
    /// `None` trusts the system's roots.
    roots: Option<Arc<TrustStore>>,
    follow_redirects: bool,
    budget: Arc<Budget>,
}

impl Req {
    fn new(method: &'static str, url: &str, timeout: Option<Duration>) -> Self {
        Req {
            method,
            url: url.to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout,
            deny_private_targets: false,
            resolver: None,
            stop: None,
            roots: None,
            follow_redirects: true,
            budget: Holder::UpstreamResponses.budget().clone(),
        }
    }

    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    /// Set this for URLs from outside; otherwise they can probe this server's private network.
    pub fn deny_private_targets(mut self) -> Self {
        self.deny_private_targets = true;
        self
    }

    pub fn resolver(mut self, resolver: HostResolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Ends the call, or reading the body, with `HttpError::Stopped` once `stop` is raised.
    pub fn stop_on(mut self, stop: Arc<Signal>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Verifies HTTPS servers against these roots instead of the system's.
    pub fn roots(mut self, roots: Arc<TrustStore>) -> Self {
        self.roots = Some(roots);
        self
    }

    /// Returns a redirect as the response, for a caller that checked where the URL leads.
    pub fn no_redirects(mut self) -> Self {
        self.follow_redirects = false;
        self
    }

    /// Replaces the budget all requests share.
    pub fn budget(mut self, budget: Arc<Budget>) -> Self {
        self.budget = budget;
        self
    }

    pub fn body_string(mut self, s: &str) -> Self {
        self.body = s.as_bytes().to_vec();
        self
    }

    pub fn body_bytes(mut self, b: Vec<u8>) -> Self {
        self.body = b;
        self
    }

    /// Follows redirects, dropping credentials when one leaves the origin. The deadline ends a
    /// loop.
    pub fn call(mut self) -> Result<Resp, HttpError> {
        let deadline = self.timeout.map(|timeout| Instant::now() + timeout);
        loop {
            if is_raised(&self.stop) {
                return Err(HttpError::Stopped);
            }
            let resp = send_one(&self, deadline).map_err(|error| {
                if is_raised(&self.stop) {
                    HttpError::Stopped
                } else {
                    error
                }
            })?;
            if self.follow_redirects && matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if let Some(loc) = resp.header("location") {
                    let next = resolve_redirect(&self.url, loc)?;
                    let current_url = parse_url(&self.url)?;
                    let next_url = parse_url(&next)?;
                    if matches!(current_url.scheme, Scheme::Https)
                        && matches!(next_url.scheme, Scheme::Http)
                    {
                        return Err(HttpError::Protocol(
                            "A redirect from HTTPS to an unencrypted HTTP URL is not allowed"
                                .to_string(),
                        ));
                    }
                    if !same_origin(&current_url, &next_url) {
                        self.headers.retain(|(name, _)| {
                            !name.eq_ignore_ascii_case("authorization")
                                && !name.eq_ignore_ascii_case("proxy-authorization")
                                && !name.eq_ignore_ascii_case("cookie")
                        });
                    }
                    self.url = next;
                    if resp.status == 303
                        || (matches!(resp.status, 301 | 302) && self.method == "POST")
                    {
                        self.method = "GET";
                        self.body.clear();
                    }
                    continue;
                }
            }
            return Ok(resp);
        }
    }
}

fn is_raised(stop: &Option<Arc<Signal>>) -> bool {
    stop.as_ref().is_some_and(|stop| stop.is_raised())
}

fn send_one(req: &Req, deadline: Option<Instant>) -> Result<Resp, HttpError> {
    let url = parse_url(&req.url)?;
    let tcp = connect(&url, req, deadline)?;
    exchange(req, &url, tcp)
}

fn exchange(req: &Req, url: &Url, mut tcp: DeadlineTcp) -> Result<Resp, HttpError> {
    let request = build_request(req, url)?;
    let stream: Box<dyn BufRead> = match url.scheme {
        Scheme::Http => {
            tcp.write_all(&request)?;
            Box::new(BufReader::new(tcp))
        }
        Scheme::Https => {
            let roots = req.roots.as_ref().unwrap_or_else(|| TrustStore::system());
            let cfg = ClientConfig {
                server_name: url.host.clone(),
                verify_name: true,
                roots: Some(roots.clone()),
                alpn: vec![b"http/1.1".to_vec()],
                ..Default::default()
            };
            let conn = client_handshake(&mut tcp, cfg)
                .map_err(|error| HttpError::Tls(error.to_string()))?;
            let mut tls = TlsStream::new(conn, tcp);
            tls.write_all(&request)?;
            Box::new(tls)
        }
    };
    Resp::read(stream, req.stop.clone(), Share::new(req.budget.clone()))
}

fn connect(url: &Url, req: &Req, deadline: Option<Instant>) -> Result<DeadlineTcp, HttpError> {
    let (host, port) = (&url.host, url.port);
    let remaining = deadline
        .map_or(Ok(Duration::MAX), time_left)
        .map_err(|_| HttpError::Connect(format!("{host}: the request took longer than allowed")))?;
    let lookup_host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = if let Ok(ip) = lookup_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if lookup_host.eq_ignore_ascii_case("localhost") {
        vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)]
    } else if let Some(resolve) = &req.resolver {
        resolve(lookup_host, remaining)
            .map_err(|error| HttpError::Connect(format!("{host}: {error}")))?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    } else {
        return Err(HttpError::Connect(format!(
            "{host}: requesting by host name needs a separate DNS server for lookups; this prevents a loop that calls the operating system DNS again"
        )));
    };
    if addrs.is_empty() {
        return Err(HttpError::Connect(format!("Could not resolve {host}")));
    }
    if req.deny_private_targets && addrs.iter().any(|addr| blocked_target(addr.ip())) {
        return Err(HttpError::Connect(format!(
            "Refusing a private, loopback, or special-purpose address: {host}"
        )));
    }
    connect_first(&addrs, deadline, &req.stop).map_err(|last| {
        HttpError::Connect(
            last.map(|e| e.to_string())
                .unwrap_or_else(|| format!("Could not connect to {host}")),
        )
    })
}

/// Connects to the first address that answers. Each attempt gets an even share of the time left,
/// so an unreachable address leaves the others their turn. The error is the last attempt's, or
/// `None` when the deadline passed before any attempt.
fn connect_first(
    addrs: &[SocketAddr],
    deadline: Option<Instant>,
    stop: &Option<Arc<Signal>>,
) -> Result<DeadlineTcp, Option<io::Error>> {
    let mut last = None;
    for (index, addr) in addrs.iter().enumerate() {
        let mut attempt = None;
        if let Some(deadline) = deadline {
            let Ok(left) = time_left(deadline) else {
                break;
            };
            let tries_left = u32::try_from(addrs.len() - index).unwrap_or(u32::MAX);
            attempt = Some(Instant::now() + left / tries_left);
        }
        match DeadlineTcp::connect(*addr, attempt, stop.clone()) {
            Ok(mut tcp) => {
                tcp.set_deadline(deadline);
                return Ok(tcp);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last)
}

/// Private, loopback, and special-purpose ranges. IPv4-mapped IPv6 is unwrapped first, or
/// the same address written another way would pass.
fn blocked_target(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_unspecified()
                || ip.is_multicast()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0)
                || (a == 192 && b == 2)
                || (a == 198 && (18..=19).contains(&b))
                || (a == 198 && b == 51)
                || (a == 203 && b == 0 && c == 113)
                || a >= 240
        }
        std::net::IpAddr::V6(ip) => {
            let octets = ip.octets();
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || octets[..4] == [0x20, 0x01, 0x0d, 0xb8]
        }
    }
}

/// A line break in a name would let the caller inject headers into the request.
fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn build_request(req: &Req, url: &Url) -> Result<Vec<u8>, HttpError> {
    let mut s = format!("{} {} HTTP/1.1\r\n", req.method, url.path);
    s.push_str(&format!("Host: {}\r\n", host_header(url)));
    s.push_str("User-Agent: OnetDNS/0.0\r\n");
    s.push_str("Accept: */*\r\n");
    s.push_str("Connection: close\r\n");
    for (k, v) in &req.headers {
        if !valid_header_name(k)
            || v.contains('\r')
            || v.contains('\n')
            || matches!(
                k.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "transfer-encoding" | "connection"
            )
        {
            return Err(HttpError::Protocol(format!(
                "Request header not allowed: {k}"
            )));
        }
        s.push_str(&format!("{k}: {v}\r\n"));
    }
    if !req.body.is_empty() {
        s.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    s.push_str("\r\n");
    let mut bytes = s.into_bytes();
    bytes.extend_from_slice(&req.body);
    Ok(bytes)
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
