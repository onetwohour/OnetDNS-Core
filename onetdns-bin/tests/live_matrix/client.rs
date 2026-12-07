//! The probes' side of each exchange: DNS over UDP, TCP and the forwarder's transports, TFTP, and
//! the management API.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_forward::{Forwarder, TrustStore, Upstream};
use onetdns_proto::{Message, Name, RData, RecordType};

use super::net::{loopback, probe_source};
use super::ANSWER_TIMEOUT;

pub fn query(id: u16, name: &str, qtype: RecordType) -> Message {
    Message::query(id, Name::from_str(name).unwrap(), qtype)
}

pub fn addresses(answer: &Message) -> Vec<IpAddr> {
    answer
        .answers
        .iter()
        .filter_map(|record| match record.rdata {
            RData::A(ip) => Some(IpAddr::V4(ip)),
            RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        })
        .collect()
}

/// The rcode, the addresses, and the owner of the authority section, which tells whose answer it
/// is.
pub fn describe(answer: &Message) -> String {
    let authority: Vec<String> = answer
        .authorities
        .iter()
        .map(|record| format!("{} {}", record.name, record.rtype.0))
        .collect();
    format!(
        "rcode {} answers {:?} authority {authority:?}",
        answer.header.rcode,
        addresses(answer)
    )
}

pub fn udp_exchange(addr: SocketAddr, request: &Message) -> Result<Message, String> {
    let bind = if addr.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket.connect(addr).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(ANSWER_TIMEOUT))
        .map_err(|e| e.to_string())?;
    socket
        .send(&request.try_encode().unwrap())
        .map_err(|e| format!("보내지 못했습니다: {e}"))?;
    let mut buf = [0u8; 65535];
    let n = socket
        .recv(&mut buf)
        .map_err(|e| format!("응답이 없습니다: {e}"))?;
    Message::parse(&buf[..n]).map_err(|e| format!("응답을 읽지 못했습니다: {e:?}"))
}

/// `proxy` puts a PROXY protocol v2 header naming the probe's own address first.
pub fn tcp_exchange(addr: SocketAddr, request: &Message, proxy: bool) -> Result<Message, String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, ANSWER_TIMEOUT).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(ANSWER_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    if proxy {
        let local = stream.local_addr().map_err(|e| e.to_string())?;
        out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
        out.push(0x21);
        match (local, addr) {
            (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                out.push(0x11);
                out.extend_from_slice(&12u16.to_be_bytes());
                out.extend_from_slice(&src.ip().octets());
                out.extend_from_slice(&dst.ip().octets());
                out.extend_from_slice(&src.port().to_be_bytes());
                out.extend_from_slice(&dst.port().to_be_bytes());
            }
            (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                out.push(0x21);
                out.extend_from_slice(&36u16.to_be_bytes());
                out.extend_from_slice(&src.ip().octets());
                out.extend_from_slice(&dst.ip().octets());
                out.extend_from_slice(&src.port().to_be_bytes());
                out.extend_from_slice(&dst.port().to_be_bytes());
            }
            _ => unreachable!(),
        }
    }
    let message = request.try_encode().unwrap();
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(&message);
    stream
        .write_all(&out)
        .map_err(|e| format!("보내지 못했습니다: {e}"))?;
    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .map_err(|e| format!("응답이 없습니다: {e}"))?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream
        .read_exact(&mut answer)
        .map_err(|e| format!("응답이 잘렸습니다: {e}"))?;
    Message::parse(&answer).map_err(|e| format!("응답을 읽지 못했습니다: {e:?}"))
}

pub fn forwarder_exchange(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    request: &Message,
) -> Result<Message, String> {
    Forwarder::with_upstreams(vec![upstream], ANSWER_TIMEOUT)
        .with_trust(trust.clone())
        .resolve(request)
        .map_err(|error| format!("{error:?}"))
}

pub fn proxy_trusted(cfg: &Config, addr: &SocketAddr) -> bool {
    let source = probe_source(addr);
    cfg.proxy_protocol_trusted
        .iter()
        .any(|net| net.contains(&source))
}

/// Plain DNS as a stub sends it: over UDP, again over TCP when the answer is truncated, with a
/// PROXY header on ports that expect one.
pub fn plain_exchange(
    cfg: &Config,
    addr: SocketAddr,
    request: &Message,
    udp: bool,
) -> Result<Message, String> {
    let proxied = cfg.proxy_protocol_ports.contains(&addr.port());
    let tcp = || {
        if proxied && !proxy_trusted(cfg, &addr) {
            return Err("PROXY 송신자를 신뢰하지 않아 TCP 로 물을 수 없습니다".to_string());
        }
        tcp_exchange(addr, request, proxied)
    };
    if !udp {
        return tcp();
    }
    let answer = udp_exchange(addr, request)?;
    if answer.header.truncated {
        tcp()
    } else {
        Ok(answer)
    }
}

/// Reads one file by TFTP (RFC 1350), octet mode.
/// An unknown opcode, which a listening server answers with an error and no transfer.
/// Whether a socket holds `addr`. A closed loopback port refuses at once; a row's ACL or rate
/// limit may leave the probe unanswered, so silence counts as bound.
pub fn udp_bound(addr: SocketAddr, packet: &[u8]) -> bool {
    let Ok(socket) = UdpSocket::bind((probe_source(&addr), 0)) else {
        return false;
    };
    let mut reply = [0u8; 512];
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .is_ok()
        && socket.connect(addr).is_ok()
        && socket.send(packet).is_ok()
        && match socket.recv(&mut reply) {
            Ok(_) => true,
            Err(error) => matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        }
}

pub fn tftp_read(server: SocketAddr, file: &str) -> Result<Vec<u8>, String> {
    let bind = if server.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    socket
        .set_read_timeout(Some(ANSWER_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut request = vec![0, 1];
    request.extend_from_slice(file.as_bytes());
    request.push(0);
    request.extend_from_slice(b"octet\0");
    socket
        .send_to(&request, server)
        .map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let (n, from) = socket
            .recv_from(&mut buf)
            .map_err(|e| format!("응답이 없습니다: {e}"))?;
        if n < 4 {
            return Err("짧은 패킷".into());
        }
        match u16::from_be_bytes([buf[0], buf[1]]) {
            3 => {
                data.extend_from_slice(&buf[4..n]);
                socket
                    .send_to(&[0, 4, buf[2], buf[3]], from)
                    .map_err(|e| e.to_string())?;
                if n < 4 + 512 {
                    return Ok(data);
                }
            }
            5 => {
                return Err(format!(
                    "오류 {}: {}",
                    u16::from_be_bytes([buf[2], buf[3]]),
                    String::from_utf8_lossy(&buf[4..n.saturating_sub(1)])
                ))
            }
            other => return Err(format!("예상하지 않은 opcode {other}")),
        }
    }
}

/// Status and body.
pub fn http(
    port: u16,
    method: &str,
    path: &str,
    token: &str,
    body: &str,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect_timeout(&loopback(port), ANSWER_TIMEOUT).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| e.to_string())?;
    let status = response
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("응답이 HTTP 가 아닙니다: {response:.80}"))?;
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();
    Ok((status, body))
}
