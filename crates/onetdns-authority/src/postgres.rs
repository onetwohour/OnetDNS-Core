//! Zone backend that speaks the PostgreSQL wire protocol. It authenticates with SCRAM-SHA-256
//! only and checks the server's signature, so the password never goes out in cleartext and, with a
//! password set, nothing else passes as the server. Server bytes are untrusted: until
//! AuthenticationOk, messages are held to the lengths libpq accepts, and the parsers never panic.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use hmac::{Mac, SimpleHmac};
use sha2::{Digest, Sha256};

use crate::budget::{SOURCE_BYTES, SOURCE_ZONES};
use crate::endpoint::{DbUrl, UrlForm};
use crate::source::ZoneSource;
use crate::sql::{self, Dialect, RowCache};
use crate::{DeadlineTcp, ZoneStore};

type HmacSha256 = SimpleHmac<Sha256>;

const URL: UrlForm = UrlForm {
    schemes: ["postgres", "postgresql"],
    port: 5432,
    user: "postgres",
    database: "postgres",
};

/// A lower count is a server forcing a weak hash.
const MIN_SCRAM_ITERATIONS: u32 = 4096;
/// Keeps a server from burning this host's CPU.
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

/// The longest authentication request libpq accepts before AuthenticationOk, length field included.
const AUTH_REQUEST_LEN: usize = 2000;
/// The longest error libpq accepts then (`MAX_ERRLEN`).
const AUTH_ERROR_LEN: usize = 30_000;

const UNVERIFIED_SERVER: &str = "The PostgreSQL server let this connection in without checking the password, so it may be another program on that port. Remove the password from zones_postgres, or have the server authenticate this user with scram-sha-256";

/// Reads zones from a PostgreSQL table, one `(origin, zone)` row per zone.
pub struct PostgresZoneSource {
    /// Loopback only.
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: onetdns_core::SecretString,
    pub database: String,
    pub table: String,
    rows: RowCache,
}

/// `sha256` needs PostgreSQL 11; an older server falls back to reading the whole table. Origins go
/// in as hex, so no quoting rule or `standard_conforming_strings` setting is involved.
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
        })
    }

    fn connect(&self) -> Result<PgConn, String> {
        let mut conn = PgConn::connect(&self.host, self.port, Duration::from_secs(10))?;
        conn.startup(&self.user, &self.database, &self.password)?;
        Ok(conn)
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

    /// Leaves out the password.
    fn describe(&self) -> String {
        format!("postgres({}:{}/{})", self.host, self.port, self.database)
    }
}

impl sql::Query for PgConn {
    fn rows(&mut self, sql: &str) -> Result<Vec<(String, String)>, String> {
        self.simple_query(sql)
    }
}

struct PgConn {
    stream: DeadlineTcp,
    /// Bytes left for startup or the current query. Headers count too, so this also bounds the
    /// message count.
    budget: usize,
}

impl PgConn {
    /// Loopback only: there is no TLS, so zone data would cross the network in the clear.
    fn connect(host: &str, port: u16, timeout: Duration) -> Result<PgConn, String> {
        let deadline = Instant::now() + timeout;
        let addr = crate::endpoint::loopback_socket_addr(host, port, "PostgreSQL")?;
        let stream = DeadlineTcp::connect(addr, deadline, None).map_err(|e| e.to_string())?;
        Ok(PgConn {
            stream,
            budget: SOURCE_BYTES,
        })
    }

    /// `tag` 0 sends the untagged startup message. The length field counts its own four bytes and
    /// is a signed 32-bit integer.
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

    /// Reads a message header and takes the whole message from the budget before its body is
    /// allocated. Returns the tag and body length; a length under 4 would make that negative.
    fn recv_header(&mut self) -> Result<(u8, usize), String> {
        let mut head = [0u8; 5];
        self.stream
            .read_exact(&mut head)
            .map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let body_len = len.checked_sub(4).ok_or("Invalid message length")?;
        self.budget = self
            .budget
            .checked_sub(len.saturating_add(1))
            .ok_or("The Postgres server sent more than the size limit allows")?;
        Ok((head[0], body_len))
    }

    fn recv_body(&mut self, body_len: usize) -> Result<Vec<u8>, String> {
        let mut body = vec![0u8; body_len];
        self.stream
            .read_exact(&mut body)
            .map_err(|e| e.to_string())?;
        Ok(body)
    }

    fn recv(&mut self) -> Result<(u8, Vec<u8>), String> {
        let (tag, body_len) = self.recv_header()?;
        Ok((tag, self.recv_body(body_len)?))
    }

    /// One authentication request before AuthenticationOk: its code and the data after it. Only
    /// requests and an error fit this phase, at the lengths libpq accepts, so a program that took
    /// the port cannot make this side allocate more before the server proves the password.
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
        let mut body = self.recv_body(body_len)?;
        if tag == b'E' {
            return Err(format!("Postgres error: {}", error_text(&body)));
        }
        let code = body.get(..4).ok_or("Authentication message is too short")?;
        let code = u32::from_be_bytes([code[0], code[1], code[2], code[3]]);
        body.drain(..4);
        Ok((code, body))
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
            let (tag, body) = self.recv()?;
            match tag {
                b'E' => return Err(format!("Postgres error: {}", error_text(&body))),
                b'Z' => return Ok(()),
                _ => {}
            }
        }
    }

    /// Refuses cleartext and MD5 authentication: the first hands the password to whatever
    /// answers on the port, the second rests on a hash with practical collisions. With a password
    /// set, the server must prove through SCRAM that it knows it; one that lets the connection in
    /// without asking could be any program that took the port while the database was down.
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

    /// Checks that the server's nonce extends ours, which stops replay, and verifies the server's
    /// signature so nothing else can pass as the server. The iteration count is capped; the
    /// message length limit bounds the rest.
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

        let salted = pbkdf2_sha256(password.as_bytes(), &salt, i);
        let client_key = hmac_sha256(&salted, b"Client Key");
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
        let server_key = hmac_sha256(&salted, b"Server Key");
        let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
        if b64_decode(verifier).as_deref() != Some(&server_sig[..]) {
            return Err(
                "The authentication signature sent by the PostgreSQL server does not match; closing the connection".into(),
            );
        }
        Ok(())
    }

    /// Reads up to ReadyForQuery even after an error, so the next query on this connection starts
    /// clean.
    fn simple_query(&mut self, sql: &str) -> Result<Vec<(String, String)>, String> {
        self.budget = SOURCE_BYTES;
        let mut body = sql.as_bytes().to_vec();
        body.push(0);
        self.send(b'Q', &body)?;

        let mut rows = Vec::new();
        let mut failed = None;
        loop {
            let (tag, body) = self.recv()?;
            match tag {
                b'D' => {
                    let [origin, zone] = parse_data_row(&body)?.map(Option::unwrap_or_default);
                    if rows.len() >= SOURCE_ZONES {
                        return Err("Postgres result exceeds the row limit".into());
                    }
                    rows.push((origin, zone));
                }
                b'C' => {}
                b'E' => failed = Some(format!("Query error: {}", error_text(&body))),
                b'Z' => return failed.map_or(Ok(rows), Err),
                _ => {}
            }
        }
    }
}

/// Column lengths are signed: -1 is NULL, which an unsigned read turns into a huge length. A
/// database in SQL_ASCII sends bytes as they are stored, so a value that is not UTF-8 is refused
/// instead of being changed into something else.
fn parse_data_row(body: &[u8]) -> Result<[Option<String>; 2], String> {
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
    let mut column = || -> Result<Option<String>, String> {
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
        Ok(Some(text.to_string()))
    };
    Ok([column()?, column()?])
}

/// Only the human-readable message field.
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

/// Returns the nonce, salt and iteration count; the count must lie within the SCRAM bounds.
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
            if !(MIN_SCRAM_ITERATIONS..=MAX_SCRAM_ITERATIONS).contains(&iterations) {
                return Err("SCRAM iteration count is out of range".into());
            }
            iterations
        },
    ))
}

/// Replaces `=` before `,`; the other order would escape the `=` in `=2C` again.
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

/// One output block is enough: SCRAM uses only the hash length. The caller range-checks the
/// iteration count.
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iters: u32) -> [u8; 32] {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut t = u;
    for _ in 1..iters {
        u = hmac_sha256(password, &u);
        for k in 0..32 {
            t[k] ^= u[k];
        }
    }
    t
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

/// `None` on a character outside the alphabet.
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
