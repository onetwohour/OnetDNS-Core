//! Files every row refers to, made once: certificates, zones, trust anchors and a policy module,
//! and the secrets the rows hold.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use onetdns_proto::Name;

use super::{PROGRAM, SERVER_NAME, UPSTREAM_NAME};

pub fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Not printed anywhere; only the harness and the server under test see them.
pub struct Secrets {
    pub token: String,
    pub token2: String,
    pub readonly: String,
    pub password_hash: String,
    pub raft_key: String,
    pub raft_next: String,
    pub raft_peer: String,
}

impl Secrets {
    pub fn new() -> Self {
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
            raft_next: hex(&derive("raft-next")),
            raft_peer: hex(peer.verifying_key().as_bytes()),
        }
    }
}

/// Files every row refers to, made once.
pub struct Fixtures {
    pub dir: PathBuf,
    pub server_pem: Vec<u8>,
    pub upstream_pem: Vec<u8>,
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
    onetdns_dnssec::anchor::root_trust_anchors()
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
pub fn zone(origin: &str, records: &str) -> String {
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
    pub fn create(root: &Path) -> Self {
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
    pub fn copy_to(&self, to: &Path) {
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

/// The OS bundle plus the test upstream's certificate, so the server trusts public upstreams and
/// the loopback relay targets together.
pub fn external_trust_file(fixtures: &Fixtures) -> PathBuf {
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
        [bundle, b"\n".to_vec(), fixtures.upstream_pem.clone()].concat(),
    )
    .unwrap();
    path
}
