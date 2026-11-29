//! Runs the real binary under configs that together put every value of every config key next to
//! every value of every other key (`values.rs`, `pairwise.rs`). Each row starts a server, is
//! asked over every transport and relay it serves, reloads into the next row, is asked again, and
//! must still be running at the end.
//!
//! The local run needs nothing outside this machine: a second server on loopback is the upstream,
//! ODoH target, OHTTP gateway, DNSCrypt relay target and zone primary. Recursion is the exception:
//! rows that recurse ask the real root servers, and preset lists are fetched from their publishers;
//! only their liveness is checked locally. The
//! external run (`live_matrix_external`, ignored by default) uses public upstreams instead; see
//! docs/development/verification.md.

mod hostile;
mod pairwise;
mod random;
mod values;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_config::Config;
use onetdns_forward::{Forwarder, TrustStore, Upstream};
use onetdns_proto::{Message, Name, RData, RecordType, ResponseCode};

use values::{Domain, DOMAINS, EXCLUDED, UNIX_ONLY, UNSET};

const READY_TIMEOUT: Duration = Duration::from_secs(90);
/// A reload answers once its filter is built, after any build already running, and a row that
/// turns on the preset lists starts one at launch.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(300);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const PROGRAM: &str = env!("CARGO_BIN_EXE_OnetDNS");
const SERVER_NAME: &str = "live.test";
const UPSTREAM_NAME: &str = "up.live.test";
const PROBE_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// Asked of public upstreams and the real roots in the external run.
const PUBLIC_NAME: &str = "example.com";

/// A key and the values the run gives it.
struct Param {
    key: &'static str,
    values: Vec<&'static str>,
}

fn params(external: bool) -> Vec<Param> {
    let mut out: Vec<Param> = DOMAINS
        .iter()
        .map(|domain: &Domain| Param {
            key: domain.key,
            values: domain
                .values(external)
                .iter()
                .copied()
                .filter(|&value| cfg!(unix) || !unix_only(domain.key, value))
                .collect(),
        })
        .collect();
    if external {
        for excluded in EXCLUDED {
            if let Some(values) = excluded.external {
                out.push(Param {
                    key: excluded.key,
                    values: values.to_vec(),
                });
            }
        }
    }
    out
}

fn unix_only(key: &str, value: &str) -> bool {
    UNIX_ONLY.iter().any(|&(k, v, _)| k == key && v == value)
}

/// Keys in `reason` as whole words.
fn named_keys(params: &[Param], reason: &str) -> Vec<usize> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    params
        .iter()
        .enumerate()
        .filter(|(_, param)| {
            reason.match_indices(param.key).any(|(at, _)| {
                let before = reason[..at].chars().next_back();
                let after = reason[at + param.key.len()..].chars().next();
                !before.is_some_and(word) && !after.is_some_and(word)
            })
        })
        .map(|(index, _)| index)
        .collect()
}

/// Fills `{...}` placeholders; an inline table's `{ ` is left alone.
fn fill(text: &str, var: &mut dyn FnMut(&str) -> String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        match tail.find('}') {
            Some(end) if !tail[..end].contains([' ', '"', '{']) && end > 0 => {
                out.push_str(&var(&tail[..end]));
                rest = &tail[end + 1..];
            }
            _ => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn render(params: &[Param], row: &[u8], var: &mut dyn FnMut(&str) -> String) -> String {
    let mut out = String::new();
    for (param, &value) in params.iter().zip(row) {
        let value = param.values[usize::from(value)];
        if value == UNSET {
            continue;
        }
        out.push_str(param.key);
        out.push_str(" = ");
        out.push_str(&fill(value, var));
        out.push('\n');
    }
    out
}

fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Released at once for the server to bind. Taken in turn from below the ephemeral ranges, so
/// neither an outgoing socket nor a later call gets the port before the server binds it.
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    const FIRST: u32 = 20000;
    const COUNT: u32 = 12000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = std::process::id();
    for _ in 0..COUNT {
        let offset = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % COUNT;
        let port = u16::try_from(FIRST + offset).unwrap();
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && UdpSocket::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
    panic!("빈 포트를 찾지 못했습니다");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Not printed anywhere; only the harness and the server under test see them.
struct Secrets {
    token: String,
    token2: String,
    readonly: String,
    password_hash: String,
    raft_key: String,
    raft_peer: String,
}

impl Secrets {
    fn new() -> Self {
        use sha2::Digest;
        let nonce = format!("{}-{:?}", std::process::id(), std::time::SystemTime::now());
        let derive = |label: &str| -> [u8; 32] {
            sha2::Sha256::digest(format!("{label}-{nonce}").as_bytes()).into()
        };
        let peer = ed25519_dalek::SigningKey::from_bytes(&derive("raft-peer"));
        Self {
            token: hex(&derive("token")),
            token2: hex(&derive("token2")),
            readonly: hex(&derive("readonly")),
            password_hash: onetdns_control::hash_password(&hex(&derive("password")))
                .expect("비밀번호 해시를 만들지 못했습니다"),
            raft_key: hex(&derive("raft-key")),
            raft_peer: hex(peer.verifying_key().as_bytes()),
        }
    }
}

/// A DNSCrypt stamp: protocol 1, no properties, then address, provider key and name.
fn dnscrypt_stamp(addr: SocketAddr, public_key: &[u8; 32], provider: &str) -> String {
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

/// Files every row refers to, made once.
struct Fixtures {
    dir: PathBuf,
    server_pem: Vec<u8>,
    upstream_pem: Vec<u8>,
}

const ZONE_TTL: &str = "$TTL 300\n";

fn anchor_key() -> onetdns_dnssec::Dnskey {
    onetdns_dnssec::sign::ZoneSigner::generate(Name::root(), [73; 32]).dnskey()
}

/// An RFC 5011 state file holding a generated root key, in the format the server keeps.
fn anchor_state() -> String {
    onetdns_dnssec::anchor::AnchorManager::bootstrap(Name::root(), vec![anchor_key()], 0)
        .serialize()
}

/// The same key as a DNSKEY record in zone file format.
fn anchor_record() -> String {
    let key = anchor_key();
    format!(
        ". IN DNSKEY {} {} {} {}\n",
        key.flags,
        key.protocol,
        key.algorithm,
        onetdns_dnssec::tsig::b64_encode(&key.public_key)
    )
}

/// The real root's DS records.
fn root_ds() -> String {
    onetdns_dnssec::root_trust_anchors()
        .iter()
        .map(|ds| {
            format!(
                ". IN DS {} {} {} {}\n",
                ds.key_tag,
                ds.algorithm,
                ds.digest_type,
                hex(&ds.digest)
            )
        })
        .collect()
}

/// With a ZONEMD record, so zones load whether or not ZONEMD is checked or required.
fn zone(origin: &str, records: &str) -> String {
    let text = format!(
        "{ZONE_TTL}$ORIGIN {origin}\n@ IN SOA ns1 hostmaster 1 3600 600 86400 300\n@ IN NS ns1\nns1 IN A 192.0.2.53\n{records}"
    );
    let parsed = onetdns_authority::parse_zone(&text, origin).expect("시험 영역을 읽지 못했습니다");
    let digest = onetdns_dnssec::compute_zonemd_simple(&parsed.axfr_records(), parsed.origin(), 1)
        .expect("ZONEMD 를 계산하지 못했습니다");
    format!("{text}@ IN ZONEMD 1 1 1 {}\n", hex(&digest))
}

fn make_cert(dir: &Path, host: &str, name: &str) -> Vec<u8> {
    let cert = dir.join(format!("{name}.pem"));
    let key = dir.join(format!("{name}.key"));
    let output = Command::new(PROGRAM)
        .args(["--cli", "cert", "--host", host, "--cert-out"])
        .arg(&cert)
        .arg("--key-out")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .expect("인증서 명령을 실행하지 못했습니다");
    assert!(
        output.status.success(),
        "인증서를 만들지 못했습니다: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(&cert).expect("인증서를 읽지 못했습니다")
}

/// Blocks names starting with `w` (current ABI: the name length at offset 32, the name at 36).
const POLICY_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $len)))
    (local.get $p))
  (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
    (if (result i32)
        (i32.and
          (i32.gt_u (i32.load16_u (i32.add (local.get $ptr) (i32.const 32))) (i32.const 0))
          (i32.eq (i32.load8_u (i32.add (local.get $ptr) (i32.const 36))) (i32.const 119)))
      (then (i32.const 2))
      (else (i32.const 0)))))
"#;

impl Fixtures {
    fn create(root: &Path) -> Self {
        let dir = root.join("fixtures");
        std::fs::create_dir_all(dir.join("zones")).unwrap();
        std::fs::create_dir_all(dir.join("tftp")).unwrap();
        std::fs::create_dir_all(dir.join("acme")).unwrap();
        let server_pem = make_cert(&dir, SERVER_NAME, "server");
        let upstream_pem = make_cert(&dir, UPSTREAM_NAME, "upstream");
        std::fs::write(dir.join("client-ca.pem"), &upstream_pem).unwrap();
        let files: &[(&str, String)] = &[
            ("block.txt", "||listblocked.probe.test^\n".into()),
            ("allow.txt", "@@||listallowed.probe.test^\n".into()),
            (
                "policy.rpz",
                zone("rpz.", "rpzblocked.probe.test CNAME .\n"),
            ),
            ("root.key", anchor_state()),
            ("root.dnskey", anchor_record()),
            ("root-ds.key", root_ds()),
            (
                "auth.zone",
                zone("auth.live.test.", "www IN A 192.0.2.70\n"),
            ),
            (
                "zones/dir.live.test.zone",
                zone("dir.live.test.", "www IN A 192.0.2.71\n"),
            ),
            ("oui.txt", "00:00:5E\tIANA\n".into()),
            ("tftp/boot.txt", "live boot file\n".into()),
        ];
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        std::fs::write(
            dir.join("policy.wasm"),
            wat::parse_str(POLICY_WAT).expect("WAT 를 컴파일하지 못했습니다"),
        )
        .unwrap();
        Self {
            dir,
            server_pem,
            upstream_pem,
        }
    }

    /// A row's own copy, since the server writes next to its files.
    fn copy_to(&self, to: &Path) {
        copy_tree(&self.dir, to);
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A running server, its log, and its events.
struct Server {
    child: Child,
    events: Receiver<Option<(String, String)>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(config: &Path, trust_file: &Path) -> Self {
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

    /// The line of the first `name` event from now.
    fn wait_for(&self, name: &str) -> Result<String, String> {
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

    fn log_text(&self) -> String {
        self.log.lock().unwrap().join("\n")
    }

    fn log_lines(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    /// The last `count` lines logged after the first `start`.
    fn log_after(&self, start: usize, count: usize) -> String {
        let log = self.log.lock().unwrap();
        let after = log.get(start..).unwrap_or_default();
        after[after.len().saturating_sub(count)..].join("\n")
    }

    /// `server.ready` is an INFO event, so under a quieter `log_level` the listeners are asked
    /// instead.
    fn wait_ready(&mut self, cfg: &Config) -> Result<(), String> {
        if !matches!(cfg.log_level.as_deref(), Some("warn" | "error")) {
            return self.wait_for("server.ready").map(|_| ());
        }
        let mut tcp: Vec<SocketAddr> = [&cfg.listen_dot, &cfg.listen_doh, &cfg.listen_dnscrypt]
            .into_iter()
            .flatten()
            .copied()
            .collect();
        if cfg.do_tcp {
            tcp.extend(&cfg.listen);
        }
        tcp.extend(cfg.control_listen);
        let udp = cfg.listen.first().filter(|_| cfg.do_udp).copied();
        let tftp = cfg.tftp_enable.then_some(cfg.tftp_listen);
        let deadline = Instant::now() + READY_TIMEOUT;
        while Instant::now() < deadline {
            if !self.running() {
                return Err("준비되기 전에 서버가 끝났습니다".into());
            }
            let tcp_up = tcp
                .iter()
                .all(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(200)).is_ok());
            let udp_up = udp.is_none_or(|addr| {
                udp_bound(
                    addr,
                    &query(1, "ready.probe.test", RecordType::A)
                        .try_encode()
                        .unwrap(),
                )
            });
            if tcp_up && udp_up && tftp.is_none_or(|addr| udp_bound(addr, &[0, 9])) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err("리스너가 열리기를 기다리다 시간이 지났습니다".into())
    }

    fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // A worker shuts down slowly after its supervisor is killed, and would overlap the next row.
        #[cfg(unix)]
        if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: kill takes no pointers. `start` made this process group for the server alone.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A SOCKS5 proxy (RFC 1928) with optional username and password (RFC 1929) that connects
/// anywhere.
fn serve_socks(stop: Arc<AtomicBool>) -> u16 {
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

/// The loopback server the rows forward to, relay through and transfer zones from.
struct UpstreamServer {
    ports: HashMap<&'static str, u16>,
    stamp: String,
    public_key: [u8; 32],
    server: Server,
}

const UPSTREAM_PROVIDER: &str = "2.dnscrypt-cert.onetdns";

impl UpstreamServer {
    fn start(root: &Path, fixtures: &Fixtures, trust_file: &Path, external: bool) -> Self {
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
        // A row with `query_source` set reaches it from this host's own address.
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
fn provider_public_key(dir: &Path) -> Option<[u8; 32]> {
    let text = std::fs::read_to_string(dir.join("dnscrypt-provider.key")).ok()?;
    let seed = decode_hex32(text.trim())?;
    Some(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes(),
    )
}

/// What a row's placeholders stand for.
struct Env<'a> {
    upstream: &'a UpstreamServer,
    secrets: &'a Secrets,
    socks: u16,
}

impl Env<'_> {
    fn var(&self, name: &str, dir: &Path, ports: &mut HashMap<String, u16>) -> String {
        if let Some(port) = name.strip_prefix("p:") {
            if let Some(taken) = ports.get(port) {
                return taken.to_string();
            }
            let fresh = free_port();
            ports.insert(port.to_string(), fresh);
            return fresh.to_string();
        }
        if name == "u:stamp" {
            return self.upstream.stamp.clone();
        }
        if let Some(port) = name.strip_prefix("u:") {
            return self.upstream.ports[port].to_string();
        }
        match name {
            "dir" => toml_path(dir),
            "socks" => self.socks.to_string(),
            "tok" => self.secrets.token.clone(),
            "tok2" => self.secrets.token2.clone(),
            "ro" => self.secrets.readonly.clone(),
            "pwhash" => self.secrets.password_hash.clone(),
            "raftkey" => self.secrets.raft_key.clone(),
            "raftpeer" => self.secrets.raft_peer.clone(),
            "src4" => outgoing_source(PUBLIC_V4),
            "src6" => outgoing_source(PUBLIC_V6),
            other => panic!("모르는 자리표시자 {{{other}}}"),
        }
    }
}

/// A rendered row: its text and typed config.
struct RowConfig {
    text: String,
    cfg: Config,
}

fn row_config(params: &[Param], row: &[u8], env: &Env, dir: &Path) -> RowConfig {
    let mut ports = HashMap::new();
    let text = render(params, row, &mut |name| env.var(name, dir, &mut ports));
    let cfg = Config::from_toml_str(&text)
        .unwrap_or_else(|error| panic!("행 설정이 유효하지 않습니다: {error}\n{text}"));
    RowConfig { text, cfg }
}

// ---- probes ----

fn query(id: u16, name: &str, qtype: RecordType) -> Message {
    Message::query(id, Name::from_str(name).unwrap(), qtype)
}

fn addresses(answer: &Message) -> Vec<IpAddr> {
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
fn describe(answer: &Message) -> String {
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

fn udp_exchange(addr: SocketAddr, request: &Message) -> Result<Message, String> {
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
fn tcp_exchange(addr: SocketAddr, request: &Message, proxy: bool) -> Result<Message, String> {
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

fn forwarder_exchange(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    request: &Message,
) -> Result<Message, String> {
    Forwarder::with_upstreams(vec![upstream], ANSWER_TIMEOUT)
        .with_trust(trust.clone())
        .resolve(request)
        .map_err(|error| format!("{error:?}"))
}

/// What a row's listeners are asked and how they must answer.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Expect {
    /// The loopback upstream's address for the probe name.
    Upstream,
    /// Recursion to the real roots: some answer is enough locally.
    AnyAnswer,
    /// An address for the public name.
    Public,
    /// NXDOMAIN: rebinding protection removed the upstream's documentation-range address.
    Rebound,
    /// SERVFAIL: no upstream passed the revocation check.
    Unverified,
    /// SERVFAIL: recursion may use only IPv6, and this host has no IPv6 route.
    NoRoute,
}

impl Expect {
    fn name(self) -> &'static str {
        match self {
            Expect::Public | Expect::NoRoute => PUBLIC_NAME,
            Expect::Upstream | Expect::AnyAnswer | Expect::Rebound | Expect::Unverified => {
                "a.probe.test"
            }
        }
    }
}

/// Revocation checking that must succeed rejects the loopback upstream: its certificate is
/// self-signed, so there is no issuer to ask. DNSCrypt does not use TLS.
fn tls_upstream_rejected(cfg: &Config, external: bool) -> bool {
    !external && cfg.tls_revocation != "off" && !cfg.tls_revocation_softfail
}

fn forwards(cfg: &Config, name: &str) -> bool {
    match cfg.backend {
        onetdns_config::BackendKind::Forward => true,
        onetdns_config::BackendKind::Recurse => false,
        onetdns_config::BackendKind::Split => {
            let listed = |list: &[String]| {
                list.iter().any(|suffix| {
                    let suffix = suffix.trim_end_matches('.');
                    name == suffix || name.ends_with(&format!(".{suffix}"))
                })
            };
            if listed(&cfg.split_forward) {
                true
            } else if listed(&cfg.split_recurse) {
                false
            } else {
                cfg.split_default == onetdns_config::SplitTarget::Forward
            }
        }
    }
}

fn expect_probe(cfg: &Config, external: bool) -> Expect {
    if external {
        let ipv6_only = !forwards(cfg, PUBLIC_NAME) && !cfg.do_ip4;
        return if ipv6_only && route_source(PUBLIC_V6).is_none() {
            Expect::NoRoute
        } else {
            Expect::Public
        };
    }
    let forwards = forwards(cfg, "a.probe.test");
    let exempt = cfg.rebind_allow.iter().any(|pattern| {
        let suffix = pattern.trim_start_matches("*.").trim_end_matches('.');
        "a.probe.test" == suffix || "a.probe.test".ends_with(&format!(".{suffix}"))
    });
    let reachable = !tls_upstream_rejected(cfg, external)
        || cfg
            .upstream_urls
            .iter()
            .any(|url| url.starts_with("sdns://"));
    match (forwards, reachable, cfg.rebind_protection && !exempt) {
        (false, _, _) => Expect::AnyAnswer,
        (true, false, _) => Expect::Unverified,
        (true, true, true) => Expect::Rebound,
        (true, true, false) => Expect::Upstream,
    }
}

fn check_probe(expect: Expect, answer: &Message) -> Result<(), String> {
    match expect {
        Expect::Upstream => {
            if answer.header.rcode == ResponseCode::NoError.0
                && addresses(answer).contains(&IpAddr::V4(PROBE_ADDR))
            {
                Ok(())
            } else {
                Err(format!(
                    "상류 주소 {PROBE_ADDR} 를 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::AnyAnswer => Ok(()),
        Expect::Rebound => {
            if answer.header.rcode == ResponseCode::NXDomain.0 && answer.answers.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "rebind_protection 의 NXDOMAIN 을 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::Unverified => {
            if answer.header.rcode == ResponseCode::ServFail.0 && answer.answers.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "폐기 여부를 확인할 수 없는 상류만 있어 SERVFAIL 을 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::NoRoute => {
            if answer.header.rcode == ResponseCode::ServFail.0 && answer.answers.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "IPv6 경로가 없는 호스트에서 IPv6 로만 재귀해 SERVFAIL 을 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
        Expect::Public => {
            if answer.header.rcode == ResponseCode::NoError.0 && !addresses(answer).is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "{PUBLIC_NAME} 의 주소를 기대했으나 {}",
                    describe(answer)
                ))
            }
        }
    }
}

/// What a client no access rule lists gets: REFUSED under "deny", nothing under "drop". Encrypted
/// transports may refuse at their own layer instead.
fn check_unlisted(
    effect: onetdns_config::AclUnlisted,
    plain: bool,
    result: Result<Message, String>,
) -> Result<(), String> {
    use onetdns_config::AclUnlisted;
    match (effect, result) {
        (AclUnlisted::Deny, Ok(answer))
            if answer.header.rcode == ResponseCode::Refused.0 && answer.answers.is_empty() =>
        {
            Ok(())
        }
        (AclUnlisted::Deny, Err(error)) if plain => Err(format!(
            "허용 목록에 없는 클라이언트에게 REFUSED 를 기대했으나 {error}"
        )),
        (_, Err(_)) => Ok(()),
        (effect, Ok(answer)) => Err(format!(
            "허용 목록에 없는 클라이언트에게 답했습니다 (acl_unlisted {effect:?}): {}",
            describe(&answer)
        )),
    }
}

/// For a probe the server must turn away.
fn expect_refused(result: Result<Message, String>, why: &str) -> Result<(), String> {
    match result {
        Ok(answer) => Err(format!("{why}: {}", describe(&answer))),
        Err(_) => Ok(()),
    }
}

fn check_blocked(cfg: &Config, answer: &Message) -> Result<(), String> {
    use onetdns_config::BlockResponseKind as BlockResponse;
    let ok = match cfg.block_response {
        BlockResponse::Nxdomain => answer.header.rcode == ResponseCode::NXDomain.0,
        BlockResponse::Refused => answer.header.rcode == ResponseCode::Refused.0,
        BlockResponse::ZeroIp => addresses(answer) == [IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
        BlockResponse::Custom => {
            let expected = cfg.block_ipv4.map(IpAddr::V4);
            addresses(answer) == expected.into_iter().collect::<Vec<_>>()
        }
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "block_response {:?} 와 다른 차단 응답: {}",
            cfg.block_response,
            describe(answer)
        ))
    }
}

struct Probe<'a> {
    fixtures: &'a Fixtures,
    upstream: &'a UpstreamServer,
    secrets: &'a Secrets,
    external: bool,
}

/// The certificates the row's listeners and the upstream present.
fn trust_source(probe: &Probe, dir: &Path, cfg: &Config) -> Vec<u8> {
    let mut pem = if cfg.tls_self_signed_host.is_some() {
        std::fs::read(dir.join("tls-self-signed.pem")).unwrap_or_default()
    } else {
        probe.fixtures.server_pem.clone()
    };
    pem.extend_from_slice(&probe.fixtures.upstream_pem);
    pem
}

impl Probe<'_> {
    fn server_trust(&self, dir: &Path, cfg: &Config) -> Arc<TrustStore> {
        Arc::new(TrustStore::from_pem(&trust_source(self, dir, cfg)))
    }

    /// Every failure of the row, one per line.
    fn run(&self, row: &RowConfig, dir: &Path) -> Vec<String> {
        let cfg = &row.cfg;
        let mut failures = Vec::new();
        let expect = expect_probe(cfg, self.external);
        let trust = self.server_trust(dir, cfg);
        let mut id = 0x4000u16;
        let mut next = |name: &str, qtype| {
            id = id.wrapping_add(1);
            query(id, name, qtype)
        };
        let mut record = |label: String, result: Result<(), String>| {
            if let Err(error) = result {
                failures.push(format!("{label}: {error}"));
            }
        };
        // Strict cookies answer a cookieless UDP query with TC, which sends it to TCP.
        let strict = cfg.cookies == onetdns_config::CookieMode::Strict;
        let turned_away = |addr: &SocketAddr, udp: bool| {
            (!udp || strict)
                && (cfg.proxy_protocol_ports.contains(&addr.port()) && !proxy_trusted(cfg, addr)
                    || !cfg.do_tcp)
        };
        // The probe sends no client ID, so only acl_allow can list it.
        let unlisted = |addr: &SocketAddr| {
            let source = probe_source(addr);
            cfg.acl_unlisted_effect()
                .filter(|_| !cfg.acl_allow.iter().any(|net| net.contains(&source)))
        };
        let judge = |addr: &SocketAddr,
                     plain: bool,
                     result: Result<Message, String>,
                     check: &dyn Fn(&Message) -> Result<(), String>| {
            match unlisted(addr) {
                Some(effect) => check_unlisted(effect, plain, result),
                None => result.and_then(|answer| check(&answer)),
            }
        };
        let rejected = tls_upstream_rejected(cfg, self.external);
        // For what reaches the upstream only over TLS.
        let unverified = |addr: &SocketAddr, result: Result<Message, String>| match unlisted(addr) {
            Some(effect) => check_unlisted(effect, false, result),
            None => expect_refused(result, "폐기 여부를 확인할 수 없는 상류로 중계했습니다"),
        };
        for addr in &cfg.listen {
            for udp in [true, false] {
                if (udp && !cfg.do_udp) || (!udp && !cfg.do_tcp) {
                    continue;
                }
                let request = next(expect.name(), RecordType::A);
                let result = plain_exchange(cfg, *addr, &request, udp);
                let label = format!("Do53 {} {addr}", if udp { "UDP" } else { "TCP" });
                // Over UDP the access list answers before strict cookies send the query to TCP.
                let acl_first = udp && unlisted(addr).is_some();
                record(
                    label,
                    if turned_away(addr, udp) && !acl_first {
                        expect_refused(result, "TCP 로 다시 물을 수 없는 질의에 답했습니다")
                    } else {
                        judge(addr, true, result, &|answer| check_probe(expect, answer))
                    },
                );
            }
        }

        let encrypted: Vec<(&SocketAddr, String, Upstream)> = [
            cfg.listen_dot
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoT {addr}"),
                        Upstream::dot(*addr, SERVER_NAME),
                    )
                })
                .collect::<Vec<_>>(),
            cfg.listen_doh
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoH {addr}"),
                        Upstream::doh(*addr, SERVER_NAME, cfg.doh_path.clone()),
                    )
                })
                .collect(),
            cfg.listen_doq
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoQ {addr}"),
                        Upstream::doq(*addr, SERVER_NAME),
                    )
                })
                .collect(),
            cfg.listen_doh3
                .iter()
                .map(|addr| {
                    (
                        addr,
                        format!("DoH3 {addr}"),
                        Upstream::doh3(*addr, SERVER_NAME, cfg.doh_path.clone()),
                    )
                })
                .collect(),
        ]
        .concat();
        // The probe has no client certificate, so mTLS must turn it away.
        let mtls = cfg.tls_client_ca.is_some();
        const NO_CLIENT_CERT: &str = "tls_client_ca 가 있는데 클라이언트 인증서 없이 답했습니다";
        for (addr, label, upstream) in encrypted {
            let request = next(expect.name(), RecordType::A);
            let result = forwarder_exchange(upstream, &trust, &request);
            record(
                label,
                if mtls {
                    expect_refused(result, NO_CLIENT_CERT)
                } else {
                    judge(addr, false, result, &|answer| check_probe(expect, answer))
                },
            );
        }

        let provider_key = provider_public_key(dir);
        for addr in &cfg.listen_dnscrypt {
            let Some(key) = provider_key else {
                record(
                    format!("DNSCrypt {addr}"),
                    Err("제공자 키 파일이 없습니다".into()),
                );
                continue;
            };
            let request = next(expect.name(), RecordType::A);
            let result = forwarder_exchange(
                Upstream::dnscrypt(*addr, cfg.dnscrypt_provider_name.clone(), key, None),
                &trust,
                &request,
            );
            record(
                format!("DNSCrypt {addr}"),
                judge(addr, false, result, &|answer| check_probe(expect, answer)),
            );
            // Through this server's relay to the upstream's DNSCrypt listener.
            let target = loopback(self.upstream.ports["dnscrypt"]);
            let relays = cfg.dnscrypt_relay
                && cfg.dnscrypt_relay_ports.contains(&target.port())
                && cfg
                    .dnscrypt_relay_allow_targets
                    .iter()
                    .any(|net| net.contains(&target.ip()));
            let request = next("a.probe.test", RecordType::A);
            let result = forwarder_exchange(
                Upstream::dnscrypt(
                    target,
                    UPSTREAM_PROVIDER,
                    self.upstream.public_key,
                    Some(*addr),
                ),
                &trust,
                &request,
            );
            record(
                format!("DNSCrypt relay {addr}"),
                match (relays, result) {
                    (true, result) => judge(addr, false, result, &|answer| {
                        check_probe(Expect::Upstream, answer)
                    }),
                    (false, Ok(answer)) => Err(format!(
                        "릴레이가 꺼졌거나 대상이 허용되지 않았는데 답이 왔습니다: {}",
                        describe(&answer)
                    )),
                    (false, Err(_)) => Ok(()),
                },
            );
        }

        let upstream_doh = loopback(self.upstream.ports["doh"]);
        for addr in &cfg.listen_doh {
            let target_host = format!("127.0.0.1:{}", upstream_doh.port());
            let proxies = cfg
                .odoh_proxy_targets
                .iter()
                .any(|url| url.contains(&target_host));
            let request = next("a.probe.test", RecordType::A);
            let result = forwarder_exchange(
                Upstream::odoh(
                    *addr,
                    SERVER_NAME,
                    onetdns_forward::odoh::proxy_request_path(
                        &cfg.doh_path,
                        &target_host,
                        "/dns-query",
                    ),
                    UPSTREAM_NAME,
                    upstream_doh,
                ),
                &trust,
                &request,
            );
            record(
                format!("ODoH proxy {addr}"),
                match (proxies && !mtls, result) {
                    (true, result) if rejected => unverified(addr, result),
                    (true, result) => judge(addr, false, result, &|answer| {
                        check_probe(Expect::Upstream, answer)
                    }),
                    (false, Ok(answer)) => Err(format!(
                        "목록에 없는 대상이나 클라이언트 인증서 없이 중계했습니다: {}",
                        describe(&answer)
                    )),
                    (false, Err(_)) => Ok(()),
                },
            );
            for relay in &cfg.ohttp_relays {
                let request = next("a.probe.test", RecordType::A);
                let result = forwarder_exchange(
                    Upstream::ohttp(
                        *addr,
                        SERVER_NAME,
                        relay.path.clone(),
                        UPSTREAM_NAME,
                        "/dns-query",
                        UPSTREAM_NAME,
                        upstream_doh,
                    ),
                    &trust,
                    &request,
                );
                record(
                    format!("OHTTP relay {addr}{}", relay.path),
                    if mtls {
                        expect_refused(result, NO_CLIENT_CERT)
                    } else if rejected {
                        unverified(addr, result)
                    } else {
                        judge(addr, false, result, &|answer| {
                            check_probe(Expect::Upstream, answer)
                        })
                    },
                );
            }
        }

        let plain = cfg.listen.first().filter(|_| cfg.do_udp || cfg.do_tcp);
        if let Some(addr) = plain.filter(|addr| !turned_away(addr, cfg.do_udp)) {
            let request = next("blocked.probe.test", RecordType::A);
            let result = plain_exchange(cfg, *addr, &request, cfg.do_udp);
            record(
                format!("차단 {addr}"),
                judge(addr, true, result, &|answer| check_blocked(cfg, answer)),
            );
        }

        if cfg.tftp_enable {
            record(
                format!("TFTP {}", cfg.tftp_listen),
                tftp_read(cfg.tftp_listen, "boot.txt").and_then(|data| {
                    if data == b"live boot file\n" {
                        Ok(())
                    } else {
                        Err(format!("다른 내용 {} 바이트", data.len()))
                    }
                }),
            );
        }

        if self.external {
            let answers = expect != Expect::NoRoute;
            for (label, result) in kdig_probes(cfg, dir, &trust_source(self, dir, cfg), answers) {
                record(label, result);
            }
        }

        if let Some(port) = control_port(row) {
            record(
                "관리 API".into(),
                http(
                    port,
                    "GET",
                    "/v1/listeners",
                    &self.secrets.token,
                    "",
                    READY_TIMEOUT,
                )
                .and_then(|(status, _)| {
                    if status == 200 {
                        Ok(())
                    } else {
                        Err(format!("상태 {status}"))
                    }
                }),
            );
        }
        failures
    }
}

/// Loopback in the listener's family, where the probes come from.
fn probe_source(addr: &SocketAddr) -> IpAddr {
    if addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    }
}

fn proxy_trusted(cfg: &Config, addr: &SocketAddr) -> bool {
    let source = probe_source(addr);
    cfg.proxy_protocol_trusted
        .iter()
        .any(|net| net.contains(&source))
}

/// Plain DNS as a stub sends it: over UDP, again over TCP when the answer is truncated, with a
/// PROXY header on ports that expect one.
fn plain_exchange(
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

/// What kdig must get from one listener.
#[derive(Clone, Copy)]
enum Kdig {
    Address,
    Refused,
    /// Turned away before an answer, or answered without one.
    NoAddress,
}

/// The rules `Probe::run` applies, for a client that sends no client certificate and no PROXY
/// header. `answers` is whether the public name resolves at all.
fn kdig_expect(cfg: &Config, addr: &SocketAddr, udp: bool, tls: bool, answers: bool) -> Kdig {
    use onetdns_config::AclUnlisted;
    if tls && cfg.tls_client_ca.is_some() {
        return Kdig::NoAddress;
    }
    let source = probe_source(addr);
    let unlisted = cfg
        .acl_unlisted_effect()
        .filter(|_| !cfg.acl_allow.iter().any(|net| net.contains(&source)));
    match unlisted {
        Some(AclUnlisted::Deny) if !tls => return Kdig::Refused,
        Some(_) => return Kdig::NoAddress,
        None => {}
    }
    // Strict cookies send a cookieless UDP query to TCP, which on these ports needs a PROXY header
    // or is not served.
    if udp
        && cfg.cookies == onetdns_config::CookieMode::Strict
        && (cfg.proxy_protocol_ports.contains(&addr.port()) || !cfg.do_tcp)
    {
        return Kdig::NoAddress;
    }
    if answers {
        Kdig::Address
    } else {
        Kdig::NoAddress
    }
}

/// The status of the last reply kdig printed, and the A addresses it printed.
fn kdig_reply(text: &str) -> (Option<&str>, Vec<Ipv4Addr>) {
    let status = text
        .lines()
        .rev()
        .find_map(|line| line.split("status: ").nth(1))
        .and_then(|rest| rest.split(';').next());
    let addresses = text
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields[..] {
                [_, _, "IN", "A", address] => address.parse().ok(),
                _ => None,
            }
        })
        .collect();
    (status, addresses)
}

/// Asks the row's plain, DoT, DoH and DoQ listeners with kdig, a client this project did not write.
fn kdig_probes(
    cfg: &Config,
    dir: &Path,
    server_pem: &[u8],
    answers: bool,
) -> Vec<(String, Result<(), String>)> {
    let ca = dir.join("probe-ca.pem");
    std::fs::write(&ca, server_pem).unwrap();
    let tls = vec![
        format!("+tls-ca={}", ca.display()),
        format!("+tls-hostname={SERVER_NAME}"),
    ];
    let mut cases: Vec<(String, SocketAddr, Vec<String>, Kdig)> = Vec::new();
    for addr in &cfg.listen {
        if cfg.do_udp {
            let want = kdig_expect(cfg, addr, true, false, answers);
            cases.push((format!("kdig UDP {addr}"), *addr, vec![], want));
        }
        if cfg.do_tcp && !cfg.proxy_protocol_ports.contains(&addr.port()) {
            let want = kdig_expect(cfg, addr, false, false, answers);
            cases.push((format!("kdig TCP {addr}"), *addr, vec!["+tcp".into()], want));
        }
    }
    let encrypted = [
        ("DoT", &cfg.listen_dot, "+tls".to_string()),
        ("DoH", &cfg.listen_doh, format!("+https={}", cfg.doh_path)),
        ("DoQ", &cfg.listen_doq, "+quic".to_string()),
    ];
    for (name, listeners, flag) in encrypted {
        for addr in listeners {
            cases.push((
                format!("kdig {name} {addr}"),
                *addr,
                [vec![flag.clone()], tls.clone()].concat(),
                kdig_expect(cfg, addr, false, true, answers),
            ));
        }
    }
    cases
        .into_iter()
        .map(|(label, addr, extra, want)| {
            let output = Command::new("kdig")
                .arg(format!("@{}", addr.ip()))
                .args(["-p", &addr.port().to_string(), "+time=8", "+retry=0"])
                .args(&extra)
                .args([PUBLIC_NAME, "A"])
                .stdin(Stdio::null())
                .output();
            let result = match output {
                Err(error) => Err(format!("kdig 를 실행하지 못했습니다: {error}")),
                Ok(output) => {
                    let text = String::from_utf8_lossy(&output.stdout);
                    let (status, addresses) = kdig_reply(&text);
                    let seen = || {
                        format!(
                            "status {} 주소 {addresses:?} {}",
                            status.unwrap_or("없음"),
                            String::from_utf8_lossy(&output.stderr).trim()
                        )
                    };
                    match want {
                        Kdig::Address if !addresses.is_empty() => Ok(()),
                        Kdig::Address => Err(format!("주소가 없습니다: {}", seen())),
                        Kdig::Refused if status == Some("REFUSED") => Ok(()),
                        Kdig::Refused => Err(format!(
                            "허용 목록에 없는 클라이언트에게 REFUSED 를 기대했으나 {}",
                            seen()
                        )),
                        Kdig::NoAddress if addresses.is_empty() => Ok(()),
                        Kdig::NoAddress => {
                            Err(format!("막혀야 할 kdig 질의에 답했습니다: {}", seen()))
                        }
                    }
                }
            };
            (label, result)
        })
        .collect()
}

/// The OS bundle plus the test upstream's certificate, so the server trusts public upstreams and
/// the loopback relay targets together.
fn external_trust_file(fixtures: &Fixtures) -> PathBuf {
    let candidates = [
        std::env::var_os("SSL_CERT_FILE").map(PathBuf::from),
        Some("/etc/ssl/certs/ca-certificates.crt".into()),
        Some("/etc/pki/tls/certs/ca-bundle.crt".into()),
        Some("/etc/ssl/cert.pem".into()),
    ];
    let bundle = candidates
        .into_iter()
        .flatten()
        .find_map(|path| std::fs::read(path).ok())
        .expect(
            "외부 실행에는 시스템 루트 인증서 PEM 묶음이 필요합니다: SSL_CERT_FILE 로 지정하세요",
        );
    let path = fixtures.dir.join("external-roots.pem");
    std::fs::write(
        &path,
        [
            bundle,
            b"
"
            .to_vec(),
            fixtures.upstream_pem.clone(),
        ]
        .concat(),
    )
    .unwrap();
    path
}

fn control_port(row: &RowConfig) -> Option<u16> {
    row.cfg.control_listen.map(|addr| addr.port())
}

/// Reads one file by TFTP (RFC 1350), octet mode.
/// An unknown opcode, which a listening server answers with an error and no transfer.
/// Whether a socket holds `addr`. A closed loopback port refuses at once; a row's ACL or rate
/// limit may leave the probe unanswered, so silence counts as bound.
fn udp_bound(addr: SocketAddr, packet: &[u8]) -> bool {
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

fn tftp_read(server: SocketAddr, file: &str) -> Result<Vec<u8>, String> {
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
fn http(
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

// ---- the run ----

/// Errors the server logs that only mean a peer the matrix leaves down is down.
fn unexpected_lines(log: &str) -> Vec<String> {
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

struct Matrix {
    params: Vec<Param>,
    rows: Vec<pairwise::Row>,
    infeasible: Vec<pairwise::Infeasible>,
}

fn validation_env_var(name: &str, fixtures: &Path, secrets: &Secrets) -> String {
    // Distinct, stable ports: validation only compares them.
    let port = |name: &str| {
        let hash = name
            .bytes()
            .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
        (20_000 + hash % 20_000).to_string()
    };
    if let Some(name) = name.strip_prefix("p:") {
        return port(name);
    }
    if name == "u:stamp" {
        return dnscrypt_stamp(loopback(1), &[7; 32], UPSTREAM_PROVIDER);
    }
    if let Some(name) = name.strip_prefix("u:") {
        return port(&format!("upstream-{name}"));
    }
    match name {
        "dir" => toml_path(fixtures),
        "socks" => port("socks"),
        "tok" => secrets.token.clone(),
        "tok2" => secrets.token2.clone(),
        "ro" => secrets.readonly.clone(),
        "pwhash" => secrets.password_hash.clone(),
        "raftkey" => secrets.raft_key.clone(),
        "raftpeer" => secrets.raft_peer.clone(),
        "src4" => outgoing_source(PUBLIC_V4),
        "src6" => outgoing_source(PUBLIC_V6),
        other => panic!("모르는 자리표시자 {{{other}}}"),
    }
}

/// Public resolvers whose routes tell which address this host sends from.
const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
const PUBLIC_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe));

/// The address this host sends from toward `public`, if it has a route there.
fn route_source(public: IpAddr) -> Option<IpAddr> {
    let bind = if public.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect((public, 53)).ok()?;
    socket.local_addr().ok().map(|local| local.ip())
}

/// A `query_source` that reaches `public`: loopback where this host has no route there.
fn outgoing_source(public: IpAddr) -> String {
    let loopback = match public {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    route_source(public).unwrap_or(loopback).to_string()
}

fn plan(external: bool, fixtures: &Path, secrets: &Secrets) -> Matrix {
    let params = params(external);
    let sizes: Vec<u8> = params
        .iter()
        .map(|param| param.values.len() as u8)
        .collect();
    // Keys with more values first: their pairs are the hardest to fit.
    let mut order: Vec<usize> = (0..params.len()).collect();
    order.sort_by_key(|&k| (std::cmp::Reverse(sizes[k]), k));
    let mut check = |row: &pairwise::Row| validate_row(&params, row, fixtures, secrets);
    let mut confirmed: HashMap<pairwise::Row, Result<(), String>> = HashMap::new();
    let mut confirm = |row: &pairwise::Row| -> Result<(), String> {
        confirmed
            .entry(row.clone())
            .or_insert_with(|| server_check(&params, row, fixtures, secrets))
            .clone()
    };
    let named = |reason: &str| named_keys(&params, reason);
    let planned = pairwise::plan(&sizes, &order, &mut check, &mut confirm, &named);
    Matrix {
        params,
        rows: planned.rows,
        infeasible: planned.infeasible,
    }
}

fn validate_row(
    params: &[Param],
    row: &[u8],
    fixtures: &Path,
    secrets: &Secrets,
) -> Result<(), String> {
    let text = render(params, row, &mut |name| {
        validation_env_var(name, fixtures, secrets)
    });
    Config::from_toml_str(&text)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// The server's own check: what validation allows but startup would refuse.
fn server_check(
    params: &[Param],
    row: &[u8],
    fixtures: &Path,
    secrets: &Secrets,
) -> Result<(), String> {
    let text = render(params, row, &mut |name| {
        validation_env_var(name, fixtures, secrets)
    });
    let check_file = fixtures.join("check.toml");
    std::fs::write(&check_file, text).unwrap();
    let output = Command::new(PROGRAM)
        .args(["--cli", "check", "--config"])
        .arg(&check_file)
        .env("ONETDNS_LOG", "error")
        .stdin(Stdio::null())
        .output()
        .expect("check 명령을 실행하지 못했습니다");
    if output.status.success() {
        Ok(())
    } else {
        // The last line is the error the command returns.
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(stderr.trim().lines().last().unwrap_or("").to_string())
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Local,
    External,
    /// `rows` rows drawn from `seed`.
    Random {
        seed: u64,
        rows: usize,
    },
}

fn random_plan(fixtures: &Path, secrets: &Secrets, seed: u64, count: usize) -> Matrix {
    let mut params = params(false);
    let mut rng = random::Rng::new(seed);
    let rows = random::plan(
        &mut params,
        count,
        &mut rng,
        &mut |params, row| validate_row(params, row, fixtures, secrets),
        &mut |params, row| server_check(params, row, fixtures, secrets),
    );
    Matrix {
        params,
        rows,
        infeasible: Vec::new(),
    }
}

fn describe_pair(params: &[Param], (k, v): (usize, u8)) -> String {
    let value = params[k].values[usize::from(v)];
    if value == UNSET {
        format!("{} (기본값)", params[k].key)
    } else {
        format!("{} = {value}", params[k].key)
    }
}

fn scratch_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "onetdns-live-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn run_matrix(mode: Mode) {
    let external = matches!(mode, Mode::External);
    let root = scratch_root(match mode {
        Mode::Local => "local",
        Mode::External => "external",
        Mode::Random { .. } => "random",
    });
    let fixtures = Fixtures::create(&root);
    let secrets = Secrets::new();
    let listed: Vec<usize> = params(external).iter().map(|p| p.values.len()).collect();
    let (matrix, mut traffic_rng) = match mode {
        Mode::Random { seed, rows } => {
            eprintln!("live matrix: 무작위 시드 {seed} (ONETDNS_LIVE_SEED 로 다시 돌립니다)");
            (
                random_plan(&fixtures.dir, &secrets, seed, rows),
                Some(random::Rng::new(!seed)),
            )
        }
        _ => (plan(external, &fixtures.dir, &secrets), None),
    };
    eprintln!(
        "live matrix: 키 {} 개, 행 {} 개, 성립하지 않는 쌍 {} 개",
        matrix.params.len(),
        matrix.rows.len(),
        matrix.infeasible.len()
    );
    for excluded in EXCLUDED {
        if !(external && excluded.external.is_some()) {
            eprintln!("  제외: {}: {}", excluded.key, excluded.reason);
        }
    }
    if !cfg!(unix) {
        for (key, value, reason) in UNIX_ONLY {
            eprintln!("  이 플랫폼에서 제외: {key} = {value}: {reason}");
        }
    }
    // One line per validation rule, with one pair it rejected.
    let mut by_reason: Vec<(&str, usize, &pairwise::Infeasible)> = Vec::new();
    for pair in &matrix.infeasible {
        match by_reason
            .iter_mut()
            .find(|(reason, _, _)| *reason == pair.reason)
        {
            Some(entry) => entry.1 += 1,
            None => by_reason.push((&pair.reason, 1, pair)),
        }
    }
    for (reason, count, pair) in by_reason {
        eprintln!(
            "  성립하지 않음 {count} 쌍: {reason} (예: {} + {})",
            describe_pair(&matrix.params, pair.first),
            describe_pair(&matrix.params, pair.second),
        );
    }
    // Comma-separated row numbers.
    let only: Option<Vec<usize>> = std::env::var("ONETDNS_LIVE_ROW").ok().map(|rows| {
        rows.split(',')
            .filter_map(|row| row.trim().parse().ok())
            .collect()
    });

    let trust_file = if external {
        let found = Command::new("kdig").arg("-V").stdin(Stdio::null()).output();
        assert!(
            found.is_ok_and(|output| output.status.success()),
            "외부 실행에는 kdig 가 필요합니다 (knot-dnsutils)"
        );
        external_trust_file(&fixtures)
    } else {
        fixtures.dir.join("upstream.pem")
    };
    let stop = Arc::new(AtomicBool::new(false));
    let upstream = UpstreamServer::start(&root, &fixtures, &trust_file, external);
    let env = Env {
        upstream: &upstream,
        secrets: &secrets,
        socks: serve_socks(stop.clone()),
    };
    let probe = Probe {
        fixtures: &fixtures,
        upstream: &upstream,
        secrets: &secrets,
        external,
    };
    let mut failures: Vec<String> = Vec::new();
    // Probe results of random rows, for a person to judge.
    let mut notes: Vec<String> = Vec::new();
    for (index, row) in matrix.rows.iter().enumerate() {
        if only.as_ref().is_some_and(|only| !only.contains(&index)) {
            continue;
        }
        let dir = root.join(format!("row-{index:03}"));
        fixtures.copy_to(&dir);
        let config_path = dir.join("onetdns.toml");
        let current = row_config(&matrix.params, row, &env, &dir);
        std::fs::write(&config_path, &current.text).unwrap();
        let mut server = Server::start(&config_path, &trust_file);
        let started = Instant::now();
        let upstream_log_start = upstream.server.log_lines();
        let mut row_failures = Vec::new();
        let mut row_notes = Vec::new();
        let mut reloaded = None;
        match server.wait_ready(&current.cfg) {
            Err(error) => row_failures.push(format!("시작: {error}")),
            Ok(_) => {
                let probed = probe.run(&current, &dir);
                match traffic_rng.as_mut() {
                    // A drawn config may answer a probe differently for a valid reason.
                    Some(rng) => {
                        row_notes.extend(probed);
                        let traffic = random::traffic(&current.cfg, rng);
                        eprintln!(
                            "행 {index:03}: 무작위 질의 {} 개 중 {} 개 응답; {}",
                            traffic.sent,
                            traffic.answered,
                            random::describe(&matrix.params, &listed, row)
                        );
                    }
                    None => row_failures.extend(probed),
                }
                // Into the next row, the first for the last one.
                let next_index = (index + 1) % matrix.rows.len();
                if let Some(port) = control_port(&current) {
                    let next = row_config(&matrix.params, &matrix.rows[next_index], &env, &dir);
                    std::fs::write(&config_path, &next.text).unwrap();
                    reloaded = Some((next_index, next.text.clone()));
                    match http(
                        port,
                        "POST",
                        "/v1/config/reload",
                        &secrets.token,
                        "",
                        RELOAD_TIMEOUT,
                    ) {
                        Ok((200, body)) => {
                            let restarted = body.contains("\"service_restart\"");
                            // The supervisor logs the new child whatever `log_level` says.
                            let ready = if restarted {
                                server
                                    .wait_for("supervisor.child_started")
                                    .and_then(|_| server.wait_ready(&next.cfg))
                            } else {
                                Ok(())
                            };
                            match ready {
                                Ok(()) => {
                                    let probed =
                                        probe.run(&next, &dir).into_iter().map(|failure| {
                                            format!("행 {next_index} 로 다시 읽은 뒤 {failure}")
                                        });
                                    if traffic_rng.is_some() {
                                        row_notes.extend(probed);
                                    } else {
                                        row_failures.extend(probed);
                                    }
                                }
                                Err(error) => row_failures
                                    .push(format!("행 {next_index} 로 다시 읽기: {error}")),
                            }
                        }
                        Ok((status, body)) => row_failures.push(format!(
                            "행 {next_index} 로 다시 읽기: 상태 {status} {body:.300}"
                        )),
                        Err(error) => {
                            row_failures.push(format!("행 {next_index} 로 다시 읽기: {error}"))
                        }
                    }
                }
                if !server.running() {
                    row_failures.push("검사가 끝나기 전에 서버가 끝났습니다".into());
                }
            }
        }
        row_failures.extend(
            unexpected_lines(&server.log_text())
                .into_iter()
                .map(|line| format!("기록: {line:.400}")),
        );
        eprintln!(
            "행 {index:03}: {} ({:.1}s)",
            if row_failures.is_empty() {
                "통과"
            } else {
                "실패"
            },
            started.elapsed().as_secs_f32()
        );
        // At once too, so a later panic does not lose them.
        for failure in &row_failures {
            eprintln!("  {failure}");
        }
        for note in &row_notes {
            eprintln!("  탐침: {note}");
        }
        let reported = if row_failures.is_empty() {
            &row_notes
        } else {
            &row_failures
        };
        if !reported.is_empty() {
            let log = server.log_text();
            let tail: Vec<&str> = log.lines().rev().take(40).collect();
            let shown = |line: &str| {
                !line.contains("token")
                    && !line.contains("password")
                    && !line.contains("secret")
                    && !line.contains("key =")
            };
            // A failure after the reload depends on what the reload changed.
            let changes = reloaded
                .map(|(next_index, next): (usize, String)| {
                    let before: Vec<&str> = current.text.lines().collect();
                    let after: Vec<&str> = next.lines().collect();
                    let removed = before.iter().filter(|line| !after.contains(line));
                    let added = after.iter().filter(|line| !before.contains(line));
                    let lines: Vec<String> = removed
                        .filter(|line| shown(line))
                        .map(|line| format!("- {line}"))
                        .chain(
                            added
                                .filter(|line| shown(line))
                                .map(|line| format!("+ {line}")),
                        )
                        .collect();
                    format!(
                        "\n  --- 행 {next_index} 로 바뀐 줄 ---\n{}",
                        lines.join("\n")
                    )
                })
                .unwrap_or_default();
            let report = format!(
                "행 {index:03} ({}):\n  {}\n  --- 설정 ---\n{}{changes}\n  --- 기록 끝 ---\n{}\n  --- 이 행 동안의 상류 서버 기록 ---\n{}",
                dir.display(),
                reported.join("\n  "),
                current
                    .text
                    .lines()
                    .filter(|line| shown(line))
                    .collect::<Vec<_>>()
                    .join("\n"),
                tail.into_iter().rev().collect::<Vec<_>>().join("\n"),
                upstream.server.log_after(upstream_log_start, 40)
            );
            if row_failures.is_empty() {
                notes.push(report);
            } else {
                failures.push(report);
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    if !notes.is_empty() {
        eprintln!(
            "탐침이 기대와 다르게 받은 무작위 행 {} 개:\n\n{}",
            notes.len(),
            notes.join("\n\n")
        );
    }
    assert!(
        failures.is_empty(),
        "실패한 행 {} 개\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    drop(upstream);
    // The supervisor's worker may hold its files a moment after the supervisor is gone.
    let deadline = Instant::now() + Duration::from_secs(10);
    while root.exists() && std::fs::remove_dir_all(&root).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn every_key_has_live_values_or_a_reason() {
    let schema: Vec<&str> = onetdns_config::schema::fields()
        .iter()
        .map(|field| field.key)
        .collect();
    let mut seen = std::collections::HashSet::new();
    for key in DOMAINS
        .iter()
        .map(|domain| domain.key)
        .chain(EXCLUDED.iter().map(|excluded| excluded.key))
    {
        assert!(seen.insert(key), "{key} 가 두 번 나옵니다");
        assert!(schema.contains(&key), "{key} 는 설정 키가 아닙니다");
    }
    let missing: Vec<&&str> = schema.iter().filter(|key| !seen.contains(*key)).collect();
    assert!(
        missing.is_empty(),
        "live matrix 의 values.rs 에 값이나 제외 이유가 없는 키: {missing:?}"
    );
    for domain in DOMAINS {
        assert!(
            domain.local.len() >= 2,
            "{} 는 값이 하나뿐이라 바뀌지 않습니다",
            domain.key
        );
    }
}

#[test]
fn live_matrix_local() {
    run_matrix(Mode::Local);
}

#[test]
#[ignore = "public upstreams and relays; see docs/development/verification.md"]
fn live_matrix_external() {
    run_matrix(Mode::External);
}

#[test]
#[ignore = "random configs and traffic; see docs/development/verification.md"]
fn live_matrix_random() {
    let seed = std::env::var("ONETDNS_LIVE_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        });
    let rows = std::env::var("ONETDNS_LIVE_RANDOM_ROWS")
        .ok()
        .and_then(|rows| rows.parse().ok())
        .unwrap_or(12);
    run_matrix(Mode::Random { seed, rows });
}
