//! Zone backend that speaks the PostgreSQL wire protocol. It authenticates with SCRAM-SHA-256
//! only and checks the server's signature, so the password never goes out in cleartext and, with a
//! password set, nothing else passes as the server. Server bytes are untrusted: until
//! AuthenticationOk, messages are held to the lengths libpq accepts, and the parsers never panic.

use std::io::{Read, Write};
use std::time::{Duration, Instant, SystemTime};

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
    name: "postgres",
    digest: "encode(sha256(convert_to(zone, 'UTF8')), 'hex')",
    literal: |sql, text| {
        sql.push_str("convert_from(decode('");
        onetdns_core::push_hex(sql, text.as_bytes());
        sql.push_str("', 'hex'), 'UTF8')");
    },
};

impl PostgresZoneSource {
    /// Reports what fails before connecting: an address the connection would refuse, and a table
    /// name that cannot go into the query.
    pub fn check(&self) -> Result<(), String> {
        crate::endpoint::loopback_socket_addr(&self.host, self.port, "PostgreSQL")?;
        sanitize_table(&self.table).map(|_| ())
    }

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
    /// An empty origin is the root zone.
    fn load(&self) -> Result<ZoneStore, String> {
        let table = sanitize_table(&self.table)?;
        let loaded = self.rows.load(&mut self.connect()?, &DIALECT, &table)?;
        if loaded.missing_origin > 0 {
            onetdns_core::warn!(event = "authority.postgres_origin_missing", table = %self.table, rows = loaded.missing_origin, "Read a row with an empty origin as the root zone; check the table if this is unintended");
        }
        Ok(loaded.store)
    }

    /// Compares each row's hash with the last load; any failure counts as a change.
    fn changed_since(&self, _last: SystemTime) -> bool {
        match (sanitize_table(&self.table), self.connect()) {
            (Ok(table), Ok(mut conn)) => self.rows.changed(&mut conn, &DIALECT, &table),
            _ => true,
        }
    }

    /// Leaves out the password.
    fn describe(&self) -> String {
        format!("postgres({}:{}/{})", self.host, self.port, self.database)
    }
}

/// Identifiers cannot be bound, so the name goes into the query as is.
fn sanitize_table(t: &str) -> Result<String, String> {
    if !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        Ok(t.to_string())
    } else {
        Err(format!("Invalid table name: {t}"))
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
        let stream = DeadlineTcp::connect(addr, deadline).map_err(|e| e.to_string())?;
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

/// Column lengths are signed: -1 is NULL, which an unsigned read turns into a huge length.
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
        Ok(Some(String::from_utf8_lossy(bytes).into_owned()))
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
mod tests {
    use super::*;

    #[test]
    fn url_parsing() {
        let s = PostgresZoneSource::from_url("postgres://dns:s3cret@db.host:6543/zonesdb", "zones")
            .unwrap();
        assert_eq!(s.user, "dns");
        assert_eq!(s.password.as_str(), "s3cret");
        assert_eq!(format!("{:?}", s.password), "<redacted>");
        assert_eq!(s.host, "db.host");
        assert_eq!(s.port, 6543);
        assert_eq!(s.database, "zonesdb");
        assert_eq!(s.table, "zones");

        let d = PostgresZoneSource::from_url("postgresql://host/db", "z").unwrap();
        assert_eq!(d.user, "postgres");
        assert_eq!(d.port, 5432);
        assert_eq!(d.host, "host");

        let q = PostgresZoneSource::from_url("postgres://dns:pa?ss@db/zones", "z").unwrap();
        assert_eq!(q.password.as_str(), "pa?ss");
        assert_eq!(q.host, "db");
    }

    /// -1 must read as NULL.
    #[test]
    fn data_row_parse() {
        let mut body = Vec::new();
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&3i32.to_be_bytes());
        body.extend_from_slice(b"abc");
        body.extend_from_slice(&(-1i32).to_be_bytes());
        let [origin, zone] = parse_data_row(&body).unwrap();
        assert_eq!(origin.as_deref(), Some("abc"));
        assert_eq!(zone, None);
    }

    #[test]
    fn every_message_is_taken_from_the_budget_before_its_body_is_read() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.write_all(&[b'N', 0, 0, 0, 4].repeat(3)).unwrap();
            socket.write_all(&[b'D', 0x7f, 0xff, 0xff, 0xff]).unwrap();
            let _ = socket.read(&mut [0; 1]);
        });
        let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(10)).unwrap();
        conn.budget = 12;
        assert!(conn.recv().is_ok());
        assert!(conn.recv().is_ok());
        let error = conn.recv().unwrap_err();
        assert!(
            error.contains("size limit"),
            "헤더도 예산에서 빼야 합니다: {error}"
        );
        conn.budget = 1 << 20;
        let error = conn.recv().unwrap_err();
        assert!(
            error.contains("size limit"),
            "본문을 기다리기 전에 거부해야 합니다: {error}"
        );
        drop(conn);
        server.join().unwrap();
    }

    #[test]
    fn a_row_without_exactly_two_columns_is_refused() {
        for ncols in [0u16, 1, 3] {
            let mut body = ncols.to_be_bytes().to_vec();
            for _ in 0..ncols {
                body.extend_from_slice(&1i32.to_be_bytes());
                body.push(b'x');
            }
            assert!(
                parse_data_row(&body).is_err(),
                "열 {ncols}개짜리 행을 받아들였습니다"
            );
        }
    }

    /// The RFC 7677 vector, both the proof and the server signature.
    #[test]
    fn pbkdf2_rfc7677_vector() {
        let salt = b64_decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let salted = pbkdf2_sha256(b"pencil", &salt, 4096);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key = sha256(&client_key);
        let auth_message = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(client_sig.iter())
            .map(|(a, b)| a ^ b)
            .collect();

        assert_eq!(
            b64_encode(&proof),
            "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );

        let server_key = hmac_sha256(&salted, b"Server Key");
        let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
        assert_eq!(
            b64_encode(&server_sig),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
    }

    #[test]
    fn server_first_parse() {
        let (r, s, i) = parse_server_first("r=abc123,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").unwrap();
        assert_eq!(r, "abc123");
        assert_eq!(s, "W22ZaJ0SNY7soEsUEjb6gQ==");
        assert_eq!(i, 4096);
    }

    #[test]
    fn table_sanitize() {
        assert!(sanitize_table("zones").is_ok());
        assert!(sanitize_table("schema.zones").is_ok());
        assert!(sanitize_table("zones; DROP TABLE x").is_err());
    }

    /// Answers the startup message with `reply`, then returns what the client sent after it.
    fn startup_server(reply: Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).unwrap();
            let mut startup = vec![0; u32::from_be_bytes(length) as usize - 4];
            socket.read_exact(&mut startup).unwrap();
            socket.write_all(&reply).unwrap();
            let mut received = Vec::new();
            let _ = socket.read_to_end(&mut received);
            received
        });
        (port, server)
    }

    #[test]
    fn the_password_never_goes_out_in_cleartext() {
        let (port, server) = startup_server(vec![b'R', 0, 0, 0, 8, 0, 0, 0, 3]);
        let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
        assert!(conn.startup("dns", "zones", "s3cret-pw").is_err());
        drop(conn);
        let received = server.join().unwrap();
        assert!(
            !received.windows(9).any(|window| window == b"s3cret-pw"),
            "{received:?}"
        );
    }

    #[test]
    fn with_a_password_the_server_must_prove_it_knows_it() {
        const AUTHENTICATED: &[u8] = &[b'R', 0, 0, 0, 8, 0, 0, 0, 0];
        const READY: &[u8] = &[b'Z', 0, 0, 0, 5, b'I'];
        for (reply, password, accepted) in [
            ([AUTHENTICATED, READY].concat(), "s3cret-pw", false),
            (READY.to_vec(), "s3cret-pw", false),
            ([AUTHENTICATED, READY].concat(), "", true),
        ] {
            let (port, server) = startup_server(reply.clone());
            let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
            let result = conn.startup("dns", "zones", password);
            drop(conn);
            server.join().unwrap();
            assert_eq!(
                result.is_ok(),
                accepted,
                "비밀번호 {password:?}, 서버 답 {reply:?}: {result:?}"
            );
        }
    }

    #[test]
    /// Refused ones carry only their header: the length alone must refuse them.
    fn authentication_messages_are_held_to_the_lengths_libpq_accepts() {
        let header = |tag: u8, len: usize| {
            let mut out = vec![tag];
            out.extend_from_slice(&(len as u32).to_be_bytes());
            out
        };
        let whole = |tag: u8, len: usize, start: &[u8]| {
            let mut out = header(tag, len);
            out.extend_from_slice(start);
            out.resize(1 + len, 0);
            out
        };
        for (reply, expected) in [
            (
                whole(b'R', AUTH_REQUEST_LEN, &3u32.to_be_bytes()),
                "cleartext",
            ),
            (header(b'R', AUTH_REQUEST_LEN + 1), "libpq"),
            (whole(b'E', AUTH_ERROR_LEN, b"SERROR\0"), "Postgres error"),
            (header(b'E', AUTH_ERROR_LEN + 1), "libpq"),
            (header(b'S', 4), "Expected an authentication request"),
        ] {
            let (port, server) = startup_server(reply);
            let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
            let error = conn.startup("dns", "zones", "s3cret-pw").unwrap_err();
            drop(conn);
            server.join().unwrap();
            assert!(
                error.contains(expected),
                "{expected:?} 오류여야 합니다: {error}"
            );
        }
    }

    #[test]
    fn a_failed_query_leaves_the_connection_ready_for_the_next() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let message = |tag: u8, body: &[u8]| {
                let mut out = vec![tag];
                out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
                out.extend_from_slice(body);
                out
            };
            let read_query = |socket: &mut std::net::TcpStream| {
                let mut head = [0u8; 5];
                socket.read_exact(&mut head).unwrap();
                let mut body =
                    vec![0; u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize - 4];
                socket.read_exact(&mut body).unwrap();
            };
            read_query(&mut socket);
            let mut reply = message(b'E', b"SERROR\0Mfunction sha256 does not exist\0\0");
            reply.extend(message(b'Z', b"I"));
            socket.write_all(&reply).unwrap();
            read_query(&mut socket);
            let mut row = vec![0u8, 2];
            for value in [&b"a.test"[..], b"zone"] {
                row.extend_from_slice(&(value.len() as i32).to_be_bytes());
                row.extend_from_slice(value);
            }
            let mut reply = message(b'D', &row);
            reply.extend(message(b'C', b"SELECT 1\0"));
            reply.extend(message(b'Z', b"I"));
            socket.write_all(&reply).unwrap();
        });
        let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
        assert!(conn.simple_query("SELECT 1").is_err());
        assert_eq!(
            conn.simple_query("SELECT 2").unwrap(),
            [("a.test".to_string(), "zone".to_string())],
            "오류 뒤에 남은 ReadyForQuery 를 다음 질의의 답으로 읽었다"
        );
        server.join().unwrap();
    }
}

/// Panic sweep for the wire parsers, which the integration sweep cannot reach.
#[cfg(test)]
mod fuzz_tests {
    use super::*;
    use onetdns_core::fuzz::{havoc, Rng};

    #[test]
    fn wire_parsers_never_panic_on_malformed_bytes() {
        let mut row = vec![0u8, 2];
        row.extend_from_slice(&5i32.to_be_bytes());
        row.extend_from_slice(b"a.com");
        row.extend_from_slice(&(-1i32).to_be_bytes());

        let first = b"r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";

        let mut rng = Rng::new(0x5047_5351_4C00_0002);
        for index in 0..20_000u32 {
            let bytes = match index % 3 {
                0 => rng.rand_bytes(200),
                1 => havoc(&mut rng, &row),
                _ => havoc(&mut rng, first),
            };
            let _ = parse_data_row(&bytes);
            let _ = parse_server_first(&String::from_utf8_lossy(&bytes));
        }
    }
}
