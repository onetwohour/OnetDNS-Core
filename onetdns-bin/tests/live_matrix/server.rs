use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_config::Config;
use onetdns_proto::RecordType;

use super::client::{query, udp_bound};
use super::fixtures::{toml_path, zone, Fixtures};
use super::net::{free_port, loopback, route_source, PUBLIC_V4, PUBLIC_V6};
use super::{PROGRAM, READY_TIMEOUT, UPSTREAM_NAME};

/// Protocol 1, no properties, then address, provider key and name.
pub fn dnscrypt_stamp(addr: SocketAddr, public_key: &[u8; 32], provider: &str) -> String {
    let mut raw = vec![0x01];
    raw.extend_from_slice(&0u64.to_le_bytes());
    for part in [
        addr.to_string().as_bytes(),
        &public_key[..],
        provider.as_bytes(),
    ] {
        raw.push(part.len() as u8);
        raw.extend_from_slice(part);
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::from("sdns://");
    for chunk in raw.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

pub struct Server {
    pub child: Child,
    events: Receiver<Option<(String, String)>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    pub fn start(config: &Path, trust_file: &Path) -> Self {
        let mut command = Command::new(PROGRAM);
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command
            .arg("run")
            .arg("--config")
            .arg(config)
            .arg("--no-web")
            .current_dir(config.parent().unwrap())
            .env("ONETDNS_LOG_FORMAT", "json")
            .env_remove("ONETDNS_LOG")
            .env("SSL_CERT_FILE", trust_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("서버를 띄우지 못했습니다");
        let stderr = child.stderr.take().unwrap();
        let (sender, events) = mpsc::channel();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink = log.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                let event = onetdns_core::json::parse(&line).ok().and_then(|json| {
                    let name = json.get("event")?.as_str()?.to_string();
                    Some((name, line.clone()))
                });
                sink.lock().unwrap().push(line);
                if let Some(event) = event {
                    if sender.send(Some(event)).is_err() {
                        return;
                    }
                }
            }
            let _ = sender.send(None);
        });
        Self { child, events, log }
    }

    pub fn wait_for(&self, name: &str) -> Result<String, String> {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(Some((event, line))) if event == name => return Ok(line),
                Ok(Some(_)) => continue,
                Ok(None) | Err(RecvTimeoutError::Disconnected) => {
                    return Err(format!("{name} 전에 서버가 끝났습니다"))
                }
                Err(RecvTimeoutError::Timeout) => {
                    return Err(format!("{name} 을 기다리다 시간이 지났습니다"))
                }
            }
        }
    }

    pub fn log_text(&self) -> String {
        self.log.lock().unwrap().join("\n")
    }

    pub fn log_lines(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    pub fn log_after(&self, start: usize, count: usize) -> String {
        let log = self.log.lock().unwrap();
        let after = log.get(start..).unwrap_or_default();
        after[after.len().saturating_sub(count)..].join("\n")
    }

    pub fn settle_log(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut seen = self.log_lines();
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_secs(1));
            let now = self.log_lines();
            if now == seen {
                return;
            }
            seen = now;
        }
    }

    /// `server.ready` is an INFO event, so a quieter `log_level` hides it.
    pub fn wait_ready(&mut self, cfg: &Config) -> Result<(), String> {
        if !matches!(cfg.log_level.as_deref(), Some("warn" | "error")) {
            return self.wait_for("server.ready").map(|_| ());
        }
        let (tcp, udp) = (tcp_listeners(cfg), udp_listeners(cfg));
        let deadline = Instant::now() + READY_TIMEOUT;
        while Instant::now() < deadline {
            if !self.running() {
                return Err("준비되기 전에 서버가 끝났습니다".into());
            }
            let tcp_up = tcp
                .iter()
                .all(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(200)).is_ok());
            if tcp_up && udp.iter().all(|(addr, packet)| udp_bound(*addr, packet)) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("리스너가 열리기를 기다리다 시간이 지났습니다".into())
    }

    pub fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

fn tcp_listeners(cfg: &Config) -> Vec<SocketAddr> {
    let encrypted = [&cfg.listen_dot, &cfg.listen_doh, &cfg.listen_dnscrypt];
    let plain = cfg.listen.iter().filter(|_| cfg.do_tcp);
    let all = encrypted.into_iter().flatten().chain(plain);
    all.chain(&cfg.control_listen).copied().collect()
}

fn udp_listeners(cfg: &Config) -> Vec<(SocketAddr, Vec<u8>)> {
    let asking = |name: &str, qtype| query(1, name, qtype).try_encode().unwrap();
    let address = asking("ready.probe.test", RecordType::A);
    let certificate = asking(&cfg.dnscrypt_provider_name, RecordType::TXT);
    // RFC 9000 gives no meaning to version 0x0a0a0a0a, so the server lists its own.
    let mut version = vec![0xc0, 0x0a, 0x0a, 0x0a, 0x0a];
    version.resize(onetdns_quic::MIN_INITIAL_DATAGRAM, 0);
    // TFTP has no opcode 9: a server answers with an error and starts no transfer.
    let opcode = vec![0, 9];
    let plain = cfg.listen.iter().filter(|_| cfg.do_udp);
    let tftp = cfg.tftp_enable.then_some(&cfg.tftp_listen);
    let quic = cfg.listen_doq.iter().chain(&cfg.listen_doh3);
    plain
        .map(|addr| (*addr, address.clone()))
        .chain(
            cfg.listen_dnscrypt
                .iter()
                .map(|addr| (*addr, certificate.clone())),
        )
        .chain(quic.map(|addr| (*addr, version.clone())))
        .chain(tftp.map(|addr| (*addr, opcode)))
        .collect()
}

impl Drop for Server {
    fn drop(&mut self) {
        // A worker shuts down slowly after its supervisor is killed and would overlap the next.
        #[cfg(unix)]
        if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: kill takes no pointers. `start` made this process group for the server alone.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// RFC 1928, with the username and password of RFC 1929.
pub fn serve_socks(stop: Arc<AtomicBool>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(client) = stream else { continue };
            std::thread::spawn(move || {
                let _ = socks_session(client);
            });
        }
    });
    port
}

fn socks_session(mut client: TcpStream) -> std::io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut head = [0u8; 2];
    client.read_exact(&mut head)?;
    let mut methods = vec![0u8; usize::from(head[1])];
    client.read_exact(&mut methods)?;
    if methods.contains(&2) {
        client.write_all(&[5, 2])?;
        let mut version = [0u8; 2];
        client.read_exact(&mut version)?;
        let mut user = vec![0u8; usize::from(version[1])];
        client.read_exact(&mut user)?;
        let mut length = [0u8; 1];
        client.read_exact(&mut length)?;
        let mut password = vec![0u8; usize::from(length[0])];
        client.read_exact(&mut password)?;
        client.write_all(&[1, 0])?;
    } else {
        client.write_all(&[5, 0])?;
    }
    let mut request = [0u8; 4];
    client.read_exact(&mut request)?;
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip)?;
            Ipv4Addr::from(ip).to_string()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip)?;
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let mut length = [0u8; 1];
            client.read_exact(&mut length)?;
            let mut name = vec![0u8; usize::from(length[0])];
            client.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);
    // Names resolve to the upstream on loopback; nothing leaves the machine.
    let target = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => loopback(port),
    };
    let upstream = TcpStream::connect_timeout(&target, Duration::from_secs(5));
    let Ok(upstream) = upstream else {
        client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Ok(());
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    client.set_read_timeout(None)?;
    let mut from_client = client.try_clone()?;
    let mut to_upstream = upstream.try_clone()?;
    let forward = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_upstream);
        let _ = to_upstream.shutdown(std::net::Shutdown::Write);
    });
    let mut from_upstream = upstream;
    let _ = std::io::copy(&mut from_upstream, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = forward.join();
    Ok(())
}

pub struct UpstreamServer {
    pub ports: HashMap<&'static str, u16>,
    pub stamp: String,
    pub public_key: [u8; 32],
    pub server: Server,
}

pub const UPSTREAM_PROVIDER: &str = "2.dnscrypt-cert.onetdns";

impl UpstreamServer {
    pub fn start(root: &Path, fixtures: &Fixtures, trust_file: &Path, external: bool) -> Self {
        let dir = root.join("upstream");
        std::fs::create_dir_all(&dir).unwrap();
        let mut ports: HashMap<&'static str, u16> = HashMap::new();
        for name in ["dns", "dot", "doh", "doq", "doh3", "dnscrypt", "dead"] {
            ports.insert(name, free_port());
        }
        std::fs::write(
            dir.join("secondary.zone"),
            zone("secondary.live.test.", "www IN A 192.0.2.80\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("catalog.zone"),
            zone("catalog.live.test.", "version IN TXT \"2\"\n"),
        )
        .unwrap();
        let fixture = |name: &str| toml_path(&fixtures.dir.join(name));
        let own: String = [PUBLIC_V4, PUBLIC_V6]
            .into_iter()
            .filter_map(route_source)
            .map(|ip| format!(r#", "{ip}/{}""#, if ip.is_ipv4() { 32 } else { 128 }))
            .collect();
        let config = format!(
            r#"listen = ["127.0.0.1:{dns}"]
listen_dot = ["127.0.0.1:{dot}"]
listen_doh = ["127.0.0.1:{doh}"]
listen_doq = ["127.0.0.1:{doq}"]
listen_doh3 = ["127.0.0.1:{doh3}"]
listen_dnscrypt = ["127.0.0.1:{dnscrypt}"]
tls_cert = "{cert}"
tls_key = "{key}"
odoh_target = true
odoh_proxy_targets = ["https://127.0.0.1:{doh}/dns-query#{UPSTREAM_NAME}"{public_target}]
ohttp_gateway = true
ohttp_relays = [{{ path = "/relay/up", gateway = "https://127.0.0.1:{doh}/.well-known/ohttp-gateway#{UPSTREAM_NAME}" }}]
upstream_urls = [{upstream}]
acl_allow = ["127.0.0.0/8", "::1/128"{own}]
local_zones = [{{ name = "probe.test", kind = "static", records = ["a.probe.test 192.0.2.1", "a.probe.test 2001:db8::1", "allowed.probe.test 192.0.2.2", "blocked.probe.test 192.0.2.3", "wasm.probe.test 192.0.2.4", "listblocked.probe.test 192.0.2.5", "refused.probe.test 192.0.2.6"] }}]
zones = [{{ origin = "secondary.live.test.", file = "{secondary}" }}, {{ origin = "catalog.live.test.", file = "{catalog}" }}]
xfr_allow = ["127.0.0.0/8"]
querylog = false
release_check = false
"#,
            dns = ports["dns"],
            dot = ports["dot"],
            doh = ports["doh"],
            doq = ports["doq"],
            doh3 = ports["doh3"],
            dnscrypt = ports["dnscrypt"],
            public_target = if external {
                r#", "https://odoh.cloudflare-dns.com/dns-query""#
            } else {
                ""
            },
            // Locally a closed port: nothing the upstream is asked leaves the machine.
            upstream = if external {
                r#""tls://1.1.1.1#cloudflare-dns.com""#.to_string()
            } else {
                format!(r#""tls://127.0.0.1:{}#{UPSTREAM_NAME}""#, ports["dead"])
            },
            cert = fixture("upstream.pem"),
            key = fixture("upstream.key"),
            secondary = toml_path(&dir.join("secondary.zone")),
            catalog = toml_path(&dir.join("catalog.zone")),
        );
        let config_path = dir.join("onetdns.toml");
        std::fs::write(&config_path, config).unwrap();
        let server = Server::start(&config_path, trust_file);
        if let Err(error) = server.wait_for("server.ready") {
            panic!(
                "상류 서버가 뜨지 않았습니다: {error}\n{}",
                server.log_text()
            );
        }
        let public_key =
            provider_public_key(&dir).expect("상류 서버의 DNSCrypt 제공자 키 파일이 없습니다");
        let stamp = dnscrypt_stamp(loopback(ports["dnscrypt"]), &public_key, UPSTREAM_PROVIDER);
        Self {
            ports,
            stamp,
            public_key,
            server,
        }
    }
}

fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

/// What the server derives from `dnscrypt-provider.key` next to its config.
pub fn provider_public_key(dir: &Path) -> Option<[u8; 32]> {
    let text = std::fs::read_to_string(dir.join("dnscrypt-provider.key")).ok()?;
    let seed = decode_hex32(text.trim())?;
    Some(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    )
}

/// Leaves out errors that only mean a peer the matrix leaves down is down.
pub fn unexpected_lines(log: &str) -> Vec<String> {
    log.lines()
        .filter(|line| {
            [
                "panicked",
                "RUST_BACKTRACE",
                "fatal runtime error",
                "supervisor.child_restarted",
            ]
            .iter()
            .any(|mark| line.contains(mark))
        })
        .map(str::to_string)
        .collect()
}
