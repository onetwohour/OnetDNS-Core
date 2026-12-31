use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Instant;

use hmac::{Mac, SimpleHmac};
use onetdns_core::memory::Share;
use onetdns_core::signal::Signal;
use onetdns_core::tcp::{DeadlineTcp, SUSPECT_AFTER};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::budget::{no_room, share};
use crate::endpoint::{DbUrl, UrlForm};
use crate::source::ZoneSource;
use crate::sql::{self, Dialect, RowCache};
use crate::ZoneStore;

type HmacSha256 = SimpleHmac<Sha256>;

const URL: UrlForm = UrlForm {
    schemes: ["postgres", "postgresql"],
    port: 5432,
    user: "postgres",
    database: "postgres",
};

/// RFC 7677 has servers ask for at least this.
const MIN_SCRAM_ITERATIONS: u32 = 4096;

/// The longest authentication request libpq accepts, length field included.
const AUTH_REQUEST_LEN: usize = 2000;
/// libpq's `MAX_ERRLEN`.
const AUTH_ERROR_LEN: usize = 30_000;

const UNVERIFIED_SERVER: &str = "The PostgreSQL server let this connection in without checking the password, so it may be another program on that port. Remove the password from zones_postgres, or have the server authenticate this user with scram-sha-256";

pub struct PostgresZoneSource {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: onetdns_core::SecretString,
    pub database: String,
    pub table: String,
    rows: RowCache,
    salted: Option<SaltedPassword>,
    stop: Option<Arc<Signal>>,
}

/// RFC 5802 lets a client keep it while the salt and the count stay.
struct SaltedPassword {
    salt: Vec<u8>,
    iterations: u32,
    hash: Zeroizing<[u8; 32]>,
}

/// `sha256` needs PostgreSQL 11. Hex needs no quoting rule.
const DIALECT: Dialect = Dialect {
    digest: "encode(sha256(convert_to(zone, 'UTF8')), 'hex')",
    literal: |sql, text| {
        sql.push_str("convert_from(decode('");
        onetdns_core::push_hex(sql, text.as_bytes());
        sql.push_str("', 'hex'), 'UTF8')");
    },
};

impl PostgresZoneSource {
    pub fn from_url(url: &str, table: &str) -> Option<PostgresZoneSource> {
        let DbUrl {
            user,
            password,
            host,
            port,
            database,
        } = DbUrl::parse(url, &URL)?;
        Some(PostgresZoneSource {
            host,
            port,
            user,
            password,
            database,
            table: table.to_string(),
            rows: RowCache::default(),
            salted: None,
            stop: None,
        })
    }

    pub fn stop_on(mut self, stop: Arc<Signal>) -> Self {
        self.stop = Some(stop);
        self
    }

    fn connect(&mut self) -> Result<PgConn, String> {
        let mut conn = PgConn::connect(&self.host, self.port, self.stop.clone())?;
        conn.salted = self.salted.take();
        let started = conn.startup(&self.user, &self.database, &self.password);
        self.salted = conn.salted.take();
        started.map(|()| conn)
    }
}

impl ZoneSource for PostgresZoneSource {
    fn check(&self) -> Result<(), String> {
        crate::endpoint::loopback_socket_addr(&self.host, self.port, "PostgreSQL")?;
        sql::check_table(&self.table)
    }

    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let mut conn = self.connect()?;
        let source = self.describe();
        self.rows.poll(&source, &mut conn, &DIALECT, &self.table)
    }

    fn describe(&self) -> String {
        format!("postgres({}:{}/{})", self.host, self.port, self.database)
    }
}

struct PgConn {
    stream: DeadlineTcp,
    body: Vec<u8>,
    share: Share,
    salted: Option<SaltedPassword>,
    stop: Option<Arc<Signal>>,
}

impl PgConn {
    fn connect(host: &str, port: u16, stop: Option<Arc<Signal>>) -> Result<PgConn, String> {
        Ok(PgConn {
            stream: crate::endpoint::connect(host, port, "PostgreSQL", stop.clone())?,
            body: Vec::new(),
            share: share(),
            salted: None,
            stop,
        })
    }

    /// The length counts its own four bytes; the startup message has no tag.
    fn send(&mut self, tag: u8, body: &[u8]) -> Result<(), String> {
        let wire_len = body
            .len()
            .checked_add(4)
            .filter(|len| i32::try_from(*len).is_ok())
            .ok_or("Outgoing Postgres message is too long")?;
        let mut msg = Vec::with_capacity(body.len() + 5);
        if tag != 0 {
            msg.push(tag);
        }
        msg.extend_from_slice(&(wire_len as u32).to_be_bytes());
        msg.extend_from_slice(body);
        self.stream.write_all(&msg).map_err(|e| e.to_string())
    }

    fn recv_header(&mut self) -> Result<(u8, usize), String> {
        let mut head = [0u8; 5];
        self.stream
            .read_exact(&mut head)
            .map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let body_len = len.checked_sub(4).ok_or("Invalid message length")?;
        Ok((head[0], body_len))
    }

    fn recv_body(&mut self, body_len: usize) -> Result<(), String> {
        self.body.clear();
        if !self.share.reserve(&mut self.body, body_len, usize::MAX) {
            return Err(no_room());
        }
        self.body.resize(body_len, 0);
        self.stream
            .read_exact(&mut self.body)
            .map_err(|e| e.to_string())
    }

    fn recv(&mut self) -> Result<u8, String> {
        let (tag, body_len) = self.recv_header()?;
        self.recv_body(body_len)?;
        Ok(tag)
    }

    fn recv_auth(&mut self) -> Result<(u32, Vec<u8>), String> {
        let (tag, body_len) = self.recv_header()?;
        let limit = match tag {
            b'R' => AUTH_REQUEST_LEN,
            b'E' => AUTH_ERROR_LEN,
            other => {
                return Err(format!(
                    "Expected an authentication request from the PostgreSQL server, got message type {:?}",
                    char::from(other)
                ))
            }
        };
        if body_len + 4 > limit {
            return Err("A PostgreSQL authentication message is longer than libpq accepts".into());
        }
        self.recv_body(body_len)?;
        if tag == b'E' {
            return Err(format!("Postgres error: {}", error_text(&self.body)));
        }
        let (code, data) = self
            .body
            .split_first_chunk()
            .ok_or("Authentication message is too short")?;
        Ok((u32::from_be_bytes(*code), data.to_vec()))
    }

    fn startup(&mut self, user: &str, database: &str, password: &str) -> Result<(), String> {
        let mut body = Vec::new();
        body.extend_from_slice(&196608u32.to_be_bytes());
        for (k, v) in [
            ("user", user),
            ("database", database),
            ("client_encoding", "UTF8"),
        ] {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        self.send(0, &body)?;
        self.authenticate(user, password)?;
        loop {
            match self.recv()? {
                b'E' => return Err(format!("Postgres error: {}", error_text(&self.body))),
                b'Z' => return Ok(()),
                _ => {}
            }
        }
    }

    /// With a password set the server must prove it too: any program could have taken the port.
    fn authenticate(&mut self, user: &str, password: &str) -> Result<(), String> {
        let mut verified = password.is_empty();
        loop {
            let (code, data) = self.recv_auth()?;
            match code {
                0 if verified => return Ok(()),
                0 => return Err(UNVERIFIED_SERVER.into()),
                10 => {
                    self.scram(user, password, &data)?;
                    verified = true;
                }
                3 => {
                    return Err(
                        "PostgreSQL cleartext password authentication is not supported; use SCRAM-SHA-256"
                            .into(),
                    )
                }
                5 => {
                    return Err(
                        "PostgreSQL MD5 authentication is not supported; use SCRAM-SHA-256".into(),
                    )
                }
                other => return Err(format!("Unsupported authentication method {other}")),
            }
        }
    }

    /// A nonce that does not extend this side's could be a replay.
    fn scram(&mut self, user: &str, password: &str, mechs: &[u8]) -> Result<(), String> {
        let mech_list = String::from_utf8_lossy(mechs);
        if !mech_list.contains("SCRAM-SHA-256") {
            return Err(format!("Unsupported SASL mechanism: {mech_list}"));
        }
        let mut nonce = [0u8; 18];
        onetdns_tls::sys::fill_random(&mut nonce);
        let client_nonce = b64_encode(&nonce);
        let client_first_bare = format!("n={},r={}", saslprep(user), client_nonce);
        let initial = format!("n,,{client_first_bare}");

        let mut body = Vec::new();
        body.extend_from_slice(b"SCRAM-SHA-256");
        body.push(0);
        body.extend_from_slice(&(initial.len() as u32).to_be_bytes());
        body.extend_from_slice(initial.as_bytes());
        self.send(b'p', &body)?;

        let (code, data) = self.recv_auth()?;
        if code != 11 {
            return Err("A SASLContinue (11) message is required".into());
        }
        let server_first = String::from_utf8_lossy(&data).to_string();
        let (r, s, i) = parse_server_first(&server_first)?;
        if !r.starts_with(&client_nonce) {
            return Err("The server nonce does not contain the client nonce".into());
        }
        let salt = b64_decode(&s).ok_or("Invalid Base64 password salt")?;
        if salt.is_empty() {
            return Err("The SCRAM password salt is empty".into());
        }

        let salted = self.salted_password(password, salt, i)?;
        let client_key = hmac_sha256(&salted[..], b"Client Key");
        let stored_key = sha256(&client_key);
        let client_final_bare = format!("c=biws,r={r}");
        let auth_message = format!("{client_first_bare},{server_first},{client_final_bare}");
        let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(client_sig.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let client_final = format!("{client_final_bare},p={}", b64_encode(&proof));
        self.send(b'p', client_final.as_bytes())?;

        let (code, data) = self.recv_auth()?;
        if code != 12 {
            return Err("A SASLFinal (12) message is required".into());
        }
        let server_final =
            std::str::from_utf8(&data).map_err(|_| "SASLFinal is not valid UTF-8")?;
        let mut verifier: Option<&str> = None;
        for attr in server_final.split(',') {
            let (key, value) = attr
                .split_once('=')
                .ok_or("Malformed SASLFinal attribute")?;
            match key {
                "v" if verifier.is_none() && !value.is_empty() => verifier = Some(value),
                "e" => return Err(format!("SCRAM server error: {value}")),
                "v" => return Err("SASLFinal verifier is duplicated or empty".into()),
                _ => return Err(format!("Unknown SASLFinal attribute: {key}")),
            }
        }
        let verifier = verifier.ok_or("SASLFinal response has no server signature")?;
        let server_key = hmac_sha256(&salted[..], b"Server Key");
        let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
        if b64_decode(verifier).as_deref() != Some(&server_sig[..]) {
            return Err(
                "The authentication signature sent by the PostgreSQL server does not match; closing the connection".into(),
            );
        }
        Ok(())
    }

    /// Any program may have taken the port, so its count gets no more time than its silence would.
    fn salted_password(
        &mut self,
        password: &str,
        salt: Vec<u8>,
        iterations: u32,
    ) -> Result<Zeroizing<[u8; 32]>, String> {
        let kept = self
            .salted
            .take()
            .filter(|kept| kept.salt == salt && kept.iterations == iterations);
        let hash = match kept {
            Some(kept) => kept.hash,
            None => {
                let until = Instant::now() + SUSPECT_AFTER;
                let stopped = || self.stop.as_ref().is_some_and(|stop| stop.is_raised());
                let give_up = || Instant::now() >= until || stopped();
                pbkdf2_sha256(password.as_bytes(), &salt, iterations, give_up).ok_or_else(|| {
                    format!("The PostgreSQL server asks for {iterations} SCRAM iterations, more than this machine computes in {} seconds", SUSPECT_AFTER.as_secs())
                })?
            }
        };
        self.salted = Some(SaltedPassword {
            salt,
            iterations,
            hash: hash.clone(),
        });
        Ok(hash)
    }
}

impl sql::Query for PgConn {
    fn rows(
        &mut self,
        sql: &str,
        each: &mut dyn FnMut(&str, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut query = sql.as_bytes().to_vec();
        query.push(0);
        self.send(b'Q', &query)?;

        let mut result = Ok(());
        loop {
            match self.recv()? {
                b'D' if result.is_ok() => {
                    result = parse_data_row(&self.body)
                        .map(|row| row.map(Option::unwrap_or_default))
                        .and_then(|[origin, zone]| each(origin, zone));
                }
                b'E' => result = Err(format!("Query error: {}", error_text(&self.body))),
                b'Z' => return result,
                _ => {}
            }
        }
    }
}

/// -1 is NULL. SQL_ASCII sends bytes as stored, so text that is not UTF-8 is refused.
fn parse_data_row(body: &[u8]) -> Result<[Option<&str>; 2], String> {
    if body.len() < 2 {
        return Err("DataRow is too short".into());
    }
    let ncols = u16::from_be_bytes([body[0], body[1]]);
    if ncols != 2 {
        return Err(format!(
            "PostgreSQL returned {ncols} columns; the query asks for two"
        ));
    }
    let mut pos: usize = 2;
    let mut column = || -> Result<Option<&str>, String> {
        let Some(header_end) = pos.checked_add(4) else {
            return Err("DataRow length calculation overflowed".into());
        };
        if header_end > body.len() {
            return Err("Invalid DataRow length".into());
        }
        let len = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if len < 0 {
            return Ok(None);
        }
        let len = usize::try_from(len).map_err(|_| "Invalid DataRow value length")?;
        let end = pos
            .checked_add(len)
            .ok_or("DataRow value length calculation overflowed")?;
        let bytes = body
            .get(pos..end)
            .ok_or("PostgreSQL row data crosses the message boundary")?;
        pos = end;
        let text = std::str::from_utf8(bytes).map_err(|_| "A row value is not valid UTF-8")?;
        Ok(Some(text))
    };
    Ok([column()?, column()?])
}

fn error_text(body: &[u8]) -> String {
    let mut pos = 0;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let start = pos;
        while pos < body.len() && body[pos] != 0 {
            pos += 1;
        }
        let val = String::from_utf8_lossy(&body[start..pos]).to_string();
        pos += 1;
        if field == b'M' {
            return val;
        }
    }
    "The server returned an error without a reason".to_string()
}

fn parse_server_first(s: &str) -> Result<(String, String, u32), String> {
    let mut r = None;
    let mut salt = None;
    let mut iter = None;
    for part in s.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            r = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("s=") {
            salt = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("i=") {
            iter = v.parse().ok();
        }
    }
    Ok((
        r.ok_or("The first PostgreSQL SCRAM server response has no nonce (r)")?,
        salt.ok_or("The first PostgreSQL SCRAM server response has no salt (s)")?,
        {
            let iterations = iter
                .ok_or("The first PostgreSQL SCRAM server response has no iteration count (i)")?;
            if iterations < MIN_SCRAM_ITERATIONS {
                return Err(format!("The PostgreSQL server asks for {iterations} SCRAM iterations, but {MIN_SCRAM_ITERATIONS} is the least a password may be hashed with"));
            }
            iterations
        },
    ))
}

/// `=` first, or the `=` of `=2C` would be escaped again.
fn saslprep(s: &str) -> String {
    s.replace('=', "=3D").replace(',', "=2C")
}

fn sha256(d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(d);
    h.finalize().into()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key)
        .expect("The HMAC key length matches the algorithm requirement");
    m.update(msg);
    m.finalize().into_bytes().into()
}

/// SCRAM uses one hash length, which is one block. None once `give_up` says so.
fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iters: u32,
    give_up: impl Fn() -> bool,
) -> Option<Zeroizing<[u8; 32]>> {
    let keyed = <HmacSha256 as Mac>::new_from_slice(password)
        .expect("The HMAC key length matches the algorithm requirement");
    let hash = |parts: [&[u8]; 2]| -> [u8; 32] {
        let mut mac = keyed.clone();
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    };
    let mut u = Zeroizing::new(hash([salt, &1u32.to_be_bytes()]));
    let mut t = u.clone();
    for done in 1..iters {
        if done % MIN_SCRAM_ITERATIONS == 0 && give_up() {
            return None;
        }
        *u = hash([&u[..], &[]]);
        for (sum, byte) in t.iter_mut().zip(u.iter()) {
            *sum ^= byte;
        }
    }
    Some(t)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 0x3f] as char);
        out.push(B64[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        let v = val(c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
#[path = "../tests/unit/postgres.rs"]
mod tests;
