//! Rows drawn at random for `live_matrix_random`, reaching value combinations and values the
//! pairwise rows never hold. Each key takes one of its listed values or, for an integer, bool or
//! enum key, sometimes any value of its kind; a row validation refuses moves keys back to the base
//! until it is accepted. Every row also gets random queries and mangled packets.
//!
//! A drawn config may rate-limit, drop, truncate or refuse anything, so only what holds for every
//! config fails a row: the server starts, reloads, stays up and never panics. What the probes
//! expected of listed values is printed for a person to judge.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_proto::{Message, Name, RecordType};

use super::pairwise::Row;
use super::{named_keys, tcp_exchange, Param};

/// Deterministic from its seed.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Every order of magnitude about as likely as the next, and the edges a parser or a timer can
/// trip on.
fn integer(rng: &mut Rng) -> String {
    match rng.below(11) {
        0 => "0".into(),
        1 => "1".into(),
        2 => u32::MAX.to_string(),
        3 => i64::MAX.to_string(),
        k => {
            let low = 10u64.pow(k as u32 - 4);
            (low + rng.next() % (low * 9)).to_string()
        }
    }
}

/// What a key of the schema's `kind` may take beyond its listed values, if anything.
fn drawn(kind: &str, meta: &str, rng: &mut Rng) -> Option<String> {
    match kind {
        "int" => Some(integer(rng)),
        "bool" => Some(["true", "false"][rng.below(2)].into()),
        "enum" => {
            let choices: Vec<&str> = meta.split('|').collect();
            Some(format!("\"{}\"", choices[rng.below(choices.len())]))
        }
        _ => None,
    }
}

/// `test` says why a row is invalid. Keys it names go back to the base one at a time, so the rest
/// of the draw survives; when it names none this row changed, a changed key goes back.
fn repair(
    params: &[Param],
    mut row: Row,
    rng: &mut Rng,
    test: &mut dyn FnMut(&[Param], &Row) -> Result<(), String>,
) -> Option<Row> {
    for _ in 0..64 {
        let reason = match test(params, &row) {
            Ok(()) => return Some(row),
            Err(reason) => reason,
        };
        let mut keys: Vec<usize> = named_keys(params, &reason)
            .into_iter()
            .filter(|&k| row[k] != 0)
            .collect();
        if keys.is_empty() {
            keys = (0..row.len()).filter(|&k| row[k] != 0).collect();
        }
        if keys.is_empty() {
            return None;
        }
        row[keys[rng.below(keys.len())]] = 0;
    }
    None
}

/// `count` valid rows. Drawn values are added to `params` so rows can index them. `check` is the
/// fast validation, `confirm` the server's own check.
pub fn plan(
    params: &mut [Param],
    count: usize,
    rng: &mut Rng,
    check: &mut dyn FnMut(&[Param], &Row) -> Result<(), String>,
    confirm: &mut dyn FnMut(&[Param], &Row) -> Result<(), String>,
) -> Vec<Row> {
    let fields = onetdns_config::schema::fields();
    let schema: Vec<Option<(&str, &str)>> = params
        .iter()
        .map(|param| {
            fields
                .iter()
                .find(|field| field.key == param.key)
                .map(|field| (field.kind, field.meta))
        })
        .collect();
    let listed: Vec<usize> = params.iter().map(|param| param.values.len()).collect();
    let mut rows = Vec::new();
    let mut attempts = 0;
    while rows.len() < count {
        attempts += 1;
        assert!(
            attempts <= count * 20,
            "유효한 무작위 행을 만들지 못했습니다"
        );
        let mut row = Vec::with_capacity(params.len());
        for (k, param) in params.iter_mut().enumerate() {
            let mut value = None;
            if let Some((kind, meta)) = schema[k] {
                if rng.below(2) == 0 && param.values.len() < usize::from(u8::MAX) {
                    value = drawn(kind, meta, rng);
                }
            }
            match value {
                Some(value) => {
                    param.values.push(Box::leak(value.into_boxed_str()));
                    row.push((param.values.len() - 1) as u8);
                }
                None => row.push(rng.below(listed[k]) as u8),
            }
        }
        let Some(row) = repair(params, row, rng, check) else {
            continue;
        };
        if let Some(row) = repair(params, row, rng, &mut |params, row| {
            check(params, row).and_then(|()| confirm(params, row))
        }) {
            rows.push(row);
        }
    }
    rows
}

/// The values of `row` that no listed value of its key produces, for the run's output.
pub fn describe(params: &[Param], listed: &[usize], row: &Row) -> String {
    params
        .iter()
        .zip(row)
        .zip(listed)
        .filter(|((_, &value), &listed)| usize::from(value) >= listed)
        .map(|((param, &value), _)| format!("{} = {}", param.key, param.values[usize::from(value)]))
        .collect::<Vec<_>>()
        .join(", ")
}

fn random_name(rng: &mut Rng) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    const SUFFIXES: &[&str] = &[
        "probe.test",
        "live.test",
        "test",
        "in-addr.arpa",
        "ip6.arpa",
        "invalid",
        "",
    ];
    let mut labels = Vec::new();
    for _ in 0..rng.below(4) {
        let len = if rng.below(8) == 0 {
            63
        } else {
            1 + rng.below(20)
        };
        labels.push(
            (0..len)
                .map(|_| char::from(CHARS[rng.below(CHARS.len())]))
                .collect::<String>(),
        );
    }
    let suffix = SUFFIXES[rng.below(SUFFIXES.len())];
    if !suffix.is_empty() {
        labels.push(suffix.to_string());
    }
    labels.join(".") + "."
}

fn random_type(rng: &mut Rng) -> RecordType {
    const COMMON: &[u16] = &[
        1, 2, 5, 6, 12, 15, 16, 28, 33, 35, 39, 41, 43, 46, 47, 48, 50, 52, 64, 65, 99, 251, 252,
        255, 257, 65280,
    ];
    if rng.below(4) == 0 {
        RecordType(rng.next() as u16)
    } else {
        RecordType(COMMON[rng.below(COMMON.len())])
    }
}

/// How many queries got any answer, out of how many were sent.
pub struct Traffic {
    pub sent: usize,
    pub answered: usize,
}

/// Random names and types to the plain listeners over UDP and TCP, then mangled packets. A
/// listener that times out three times in a row is left alone: the config may drop the probe.
pub fn traffic(cfg: &Config, rng: &mut Rng) -> Traffic {
    const QUERIES: usize = 24;
    const MANGLED: usize = 16;
    let mut out = Traffic {
        sent: 0,
        answered: 0,
    };
    for addr in cfg.listen.iter().take(2) {
        let mut silent = 0;
        for i in 0..QUERIES {
            if silent >= 3 {
                break;
            }
            let Ok(name) = Name::from_str(&random_name(rng)) else {
                continue;
            };
            let mut request = Message::query(rng.next() as u16, name, random_type(rng));
            request.header.recursion_desired = rng.below(2) == 0;
            let proxied = cfg.proxy_protocol_ports.contains(&addr.port());
            let result = if i % 4 == 3 && cfg.do_tcp && !proxied {
                tcp_exchange(*addr, &request, false)
            } else if cfg.do_udp {
                udp_query(
                    *addr,
                    &request.try_encode().unwrap(),
                    Duration::from_secs(2),
                )
                .ok_or_else(|| "응답 없음".to_string())
                .and_then(|bytes| Message::parse(&bytes).map_err(|e| format!("{e:?}")))
            } else {
                continue;
            };
            out.sent += 1;
            match result {
                Ok(answer) if answer.header.id == request.header.id => {
                    out.answered += 1;
                    silent = 0;
                }
                _ => silent += 1,
            }
        }
        if !cfg.do_udp {
            continue;
        }
        let Ok(name) = Name::from_str("a.probe.test.") else {
            continue;
        };
        let valid = Message::query(0x5151, name, RecordType(1))
            .try_encode()
            .unwrap();
        for _ in 0..MANGLED {
            let mut packet = valid.clone();
            for _ in 0..1 + rng.below(6) {
                let at = rng.below(packet.len());
                match rng.below(4) {
                    0 => packet[at] = rng.next() as u8,
                    1 => packet[at] ^= 1 << rng.below(8),
                    2 => packet.truncate(at.max(1)),
                    _ => packet.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
                }
            }
            let _ = udp_query(*addr, &packet, Duration::from_millis(200));
        }
    }
    out
}

fn udp_query(addr: SocketAddr, packet: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let bind = if addr.is_ipv6() {
        "[::1]:0"
    } else {
        "127.0.0.1:0"
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(addr).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.send(packet).ok()?;
    let mut buf = [0u8; 65535];
    let n = socket.recv(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}
