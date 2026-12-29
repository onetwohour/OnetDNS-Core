//! HTTP/1.1 client for the requests this server sends itself.
//! Host names are never resolved through the operating system: this server may be that
//! machine's DNS, so the caller passes a resolver. Ambiguous response framing is rejected, so
//! this client and a middlebox cannot split one response differently.

mod response;
mod url;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::memory::{upstream_responses, Budget, Share};
use onetdns_core::tcp::DeadlineTcp;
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
    /// The stop flag passed to `Req::stop_on` was set.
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
    stop: Option<Arc<AtomicBool>>,
    /// `None` trusts the system's roots.
    roots: Option<TrustStore>,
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
            budget: upstream_responses().clone(),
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

    /// With a timeout, ends the call with `HttpError::Stopped` soon after `flag` is set.
    pub fn stop_on(mut self, flag: Arc<AtomicBool>) -> Self {
        self.stop = Some(flag);
        self
    }

    /// Verifies HTTPS servers against these roots instead of the system's.
    pub fn roots(mut self, roots: TrustStore) -> Self {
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
            if is_set(&self.stop) {
                return Err(HttpError::Stopped);
            }
            let resp = send_one(&self, deadline).map_err(|error| {
                if is_set(&self.stop) {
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

fn is_set(stop: &Option<Arc<AtomicBool>>) -> bool {
    stop.as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn send_one(req: &Req, deadline: Option<Instant>) -> Result<Resp, HttpError> {
    let url = parse_url(&req.url)?;
    let stream = connect(
        &url.host,
        url.port,
        deadline,
        req.deny_private_targets,
        req.resolver.as_ref(),
    )?;
    let Some(deadline) = deadline else {
        return exchange(req, &url, stream);
    };
    let mut tcp = DeadlineTcp::new(stream, deadline);
    if let Some(flag) = &req.stop {
        tcp = tcp.stop_on(flag.clone());
    }
    exchange(req, &url, tcp)
}

fn exchange<S: Read + Write + 'static>(
    req: &Req,
    url: &Url,
    mut tcp: S,
) -> Result<Resp, HttpError> {
    let request = build_request(req, url)?;
    let stream: Box<dyn BufRead> = match url.scheme {
        Scheme::Http => {
            tcp.write_all(&request)?;
            Box::new(BufReader::new(tcp))
        }
        Scheme::Https => {
            let roots = req.roots.as_ref().unwrap_or_else(|| system_roots());
            let cfg = ClientConfig {
                server_name: url.host.clone(),
                verify_name: true,
                roots: Some(roots.clone()),
                alpn: vec![b"http/1.1".to_vec()],
                ..Default::default()
            };
            let conn = client_handshake(&mut tcp, &cfg)
                .map_err(|error| HttpError::Tls(error.to_string()))?;
            let mut tls = TlsStream::new(conn, tcp);
            tls.write_all(&request)?;
            Box::new(tls)
        }
    };
    Resp::read(stream, req.stop.clone(), Share::new(req.budget.clone()))
}

fn connect(
    host: &str,
    port: u16,
    deadline: Option<Instant>,
    deny_private_targets: bool,
    resolver: Option<&HostResolver>,
) -> Result<TcpStream, HttpError> {
    let remaining = match deadline {
        Some(deadline) => onetdns_core::tcp::time_left(deadline).map_err(|_| {
            HttpError::Connect(format!("{host}: the request took longer than allowed"))
        })?,
        None => Duration::MAX,
    };
    let lookup_host = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<SocketAddr> = if let Ok(ip) = lookup_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if lookup_host.eq_ignore_ascii_case("localhost") {
        vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)]
    } else if let Some(resolve) = resolver {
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
    if deny_private_targets && addrs.iter().any(|addr| blocked_target(addr.ip())) {
        return Err(HttpError::Connect(format!(
            "Refusing a private, loopback, or special-purpose address: {host}"
        )));
    }
    connect_first(&addrs, deadline).map_err(|last| {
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
) -> Result<TcpStream, Option<std::io::Error>> {
    let mut last = None;
    for (index, addr) in addrs.iter().enumerate() {
        let attempt = match deadline {
            Some(deadline) => {
                let Ok(left) = onetdns_core::tcp::time_left(deadline) else {
                    break;
                };
                let tries_left = u32::try_from(addrs.len() - index).unwrap_or(u32::MAX);
                TcpStream::connect_timeout(addr, left / tries_left)
            }
            None => TcpStream::connect(addr),
        };
        match attempt {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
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

fn system_roots() -> &'static TrustStore {
    static ROOTS: OnceLock<TrustStore> = OnceLock::new();
    ROOTS.get_or_init(TrustStore::system)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    use onetdns_core::test_sockets::deadline_accept;

    fn mock_server(response: &'static [u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(response);
            }
        });
        format!("http://{addr}/x")
    }

    #[test]
    fn get_plain_content_length() {
        let url =
            mock_server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        let resp = get(&url, None).call().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(*resp.into_text().unwrap(), "hello");
    }

    #[test]
    fn an_unreachable_address_leaves_time_for_the_next() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // TEST-NET-1 is never routed, so a connect there hangs or fails at once.
        let unreachable = SocketAddr::from(([192, 0, 2, 1], listener.local_addr().unwrap().port()));
        let addrs = [unreachable, listener.local_addr().unwrap()];
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(connect_first(&addrs, Some(deadline)).is_ok());
        deadline_accept(&listener);
    }

    fn redirect_chain(hops: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for hop in 0..=hops {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let response = if hop < hops {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: /{}\r\nContent-Length: 0\r\n\r\n",
                        hop + 1
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_string()
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{addr}/0")
    }

    #[test]
    fn redirects_are_followed_until_the_deadline() {
        let resp = get(&redirect_chain(16), Some(Duration::from_secs(5)))
            .call()
            .expect("리다이렉트 16번을 따라가지 못했습니다");
        assert_eq!(*resp.into_text().unwrap(), "ok");

        let (sender, receiver) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let url = redirect_chain(usize::MAX);
            let _ = sender.send(get(&url, Some(Duration::from_millis(200))).call().is_err());
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(2)),
            Ok(true),
            "끝없는 리다이렉트가 기한에 끝나지 않았습니다"
        );
    }

    #[test]
    fn slow_drip_response_cannot_reset_request_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut stream = deadline_accept(&listener);
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello" {
                if stream.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
        });

        let started = Instant::now();
        let url = format!("http://{addr}/slow");
        let result = get(&url, Some(Duration::from_millis(120))).call();
        assert!(
            matches!(result, Err(HttpError::Io(_))),
            "응답을 읽다가 기한에 끝나지 않았습니다: {:?}",
            result.err()
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().unwrap();
    }

    #[test]
    fn a_stalled_download_ends_soon_after_the_stop_flag_is_set() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let mut stream = deadline_accept(&listener);
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nh");
            let _ = done_rx.recv();
        });
        let stop = Arc::new(AtomicBool::new(false));
        let setter = {
            let stop = stop.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(200));
                stop.store(true, Ordering::Relaxed);
            })
        };

        let started = Instant::now();
        let url = format!("http://{addr}/stalled");
        let result = get(&url, Some(Duration::from_secs(60)))
            .stop_on(stop)
            .call();
        match result.unwrap().into_bytes() {
            Err(HttpError::Stopped) => {}
            Err(error) => panic!("중단 대신 다른 오류로 끝났습니다: {error}"),
            Ok(_) => panic!("멈춘 응답을 받았습니다"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "중단 플래그를 보고도 기한까지 기다렸습니다"
        );
        let _ = done_tx.send(());
        setter.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn custom_resolver_bypasses_system_dns() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let calls_for_resolver = calls.clone();
        let resolver: HostResolver = Arc::new(move |host, _| {
            assert_eq!(host, "updates.test");
            calls_for_resolver.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(vec!["127.0.0.1".parse().unwrap()])
        });
        let url = format!("http://updates.test:{}/list.txt", addr.port());
        let response = get(&url, Some(Duration::from_secs(5)))
            .resolver(resolver)
            .call()
            .unwrap();
        assert_eq!(*response.into_text().unwrap(), "ok");
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn hostname_never_falls_back_to_system_dns() {
        let url = "http://unconfigured.invalid/";
        let error = match get(url, Some(Duration::from_millis(50))).call() {
            Err(error) => error.to_string(),
            Ok(_) => panic!("resolver 없는 hostname 요청은 실패해야 함"),
        };
        assert!(error.contains("separate DNS server"), "{error}");
    }

    #[test]
    fn private_target_filter_normalizes_mapped_and_reserved_addresses() {
        for address in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8::1",
        ] {
            assert!(blocked_target(address.parse().unwrap()), "{address}");
        }
        assert!(!blocked_target("1.1.1.1".parse().unwrap()));
        assert!(!blocked_target("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn private_target_filter_rejects_localhost_before_connecting() {
        let result = get("http://localhost/", Some(Duration::from_millis(50)))
            .deny_private_targets()
            .call();
        let error = match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("private localhost target must be rejected"),
        };
        assert!(error.contains("private, loopback"), "{error}");
    }

    #[test]
    fn get_chunked_decodes() {
        let url = mock_server(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n",
        );
        let resp = get(&url, Some(Duration::from_secs(5))).call().unwrap();
        assert_eq!(*resp.into_text().unwrap(), "Wikipedia");
    }

    #[test]
    fn post_with_body_and_header() {
        let url =
            mock_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let resp = post(&url, Some(Duration::from_secs(5)))
            .header("Content-Type", "application/json")
            .body_string("{\"domain\":\"x.test\"}")
            .call()
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(*resp.into_text().unwrap(), "ok");
    }

    /// A response ends where its framing says, while the server still holds the connection open.
    #[test]
    fn a_complete_response_does_not_wait_for_the_close() {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".as_slice(),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            let server = thread::spawn(move || {
                let mut stream = deadline_accept(&listener);
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                stream.write_all(response).unwrap();
                let _ = done_rx.recv();
            });
            let result = get(&format!("http://{addr}/"), Some(Duration::from_secs(5))).call();
            let body = result.unwrap().into_text();
            let _ = done_tx.send(());
            server.join().unwrap();
            let body = body.expect("다 받은 응답에서 연결이 닫히기를 기다렸습니다");
            assert_eq!(*body, "ok");
        }
    }

    #[test]
    fn a_redirect_is_the_response_when_redirects_are_off() {
        let url = mock_server(
            b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\n\r\n",
        );
        let resp = post(&url, Some(Duration::from_secs(2)))
            .no_redirects()
            .call()
            .expect("리디렉트를 따라갔습니다");
        assert_eq!(resp.status, 307);
        assert_eq!(resp.header("location"), Some("http://192.0.2.1/"));
    }

    #[test]
    #[ignore]
    fn live_https_fetch() {
        let bootstrap = ["1.1.1.1".parse().unwrap()];
        let resolver: HostResolver = Arc::new(move |host, timeout| {
            onetdns_forward::resolve_via_bootstrap(host, &bootstrap, timeout)
                .map(|(ip, _ttl)| vec![ip])
                .ok_or_else(|| format!("bootstrap 해석 실패: {host}"))
        });
        let resp = get("https://example.com/", Some(Duration::from_secs(10)))
            .resolver(resolver)
            .call()
            .expect("HTTPS 요청");
        assert_eq!(resp.status, 200);
        let body = resp.into_text().unwrap();
        assert!(
            body.to_ascii_lowercase().contains("example domain"),
            "본문: {}",
            &body[..body.len().min(200)]
        );
    }

    #[test]
    fn a_request_can_bring_its_own_budget() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let budget = Arc::new(Budget::new(1));
        let refused = get(&mock_server(answer), None).budget(budget).call();
        assert!(matches!(refused, Err(HttpError::NoRoom)));
    }

    #[test]
    fn rejects_request_header_injection_and_bad_ports() {
        assert!(parse_url("http://example.com:0/").is_err());
        let url = parse_url("https://example.com/").unwrap();
        let req = get("https://example.com/", None).header("X-Test", "ok\r\nInjected: yes");
        assert!(build_request(&req, &url).is_err());
        let req = get("https://example.com/", None).header("Content-Length", "3");
        assert!(build_request(&req, &url).is_err());
    }
}
