//! Reads zones from MySQL or MariaDB by speaking the wire protocol directly, without linking a
//! client library. Only connect, authenticate, and simple queries are needed, so the protocol is
//! not implemented in full.
//!
//! Bytes from the server are untrusted: the handshake parser, reached before authentication, and
//! the row parser must not panic on any input.

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::budget::{SOURCE_BYTES, SOURCE_ZONES};
use crate::endpoint::{DbUrl, UrlForm};
use crate::source::ZoneSource;
use crate::sql::{self, Dialect, RowCache};
use crate::{DeadlineTcp, ZoneStore};

const URL: UrlForm = UrlForm {
    schemes: ["mysql", "mariadb"],
    port: 3306,
    user: "root",
    database: "",
};

/// The most one packet carries; a payload this long continues in the next packet.
const MAX_PACKET_PAYLOAD: usize = 0xFF_FFFF;

const CLIENT_LONG_PASSWORD: u32 = 0x0000_0001;
const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x0000_8000;
const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
const CLIENT_CONNECT_WITH_DB: u32 = 0x0000_0008;

pub struct MysqlZoneSource {
    /// Loopback only.
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: onetdns_core::SecretString,
    pub database: String,
    pub table: String,
    rows: RowCache,
}

/// `X'..'` is a binary string: nothing in an origin can end it, and it matches bytes whatever the
/// collation or `NO_BACKSLASH_ESCAPES`. The connection reads rows in utf8mb4 whatever the column is
/// stored in, so the hash is of that form too.
const DIALECT: Dialect = Dialect {
    digest: "SHA2(CONVERT(zone USING utf8mb4), 256)",
    literal: |sql, text| {
        sql.push_str("X'");
        onetdns_core::push_hex(sql, text.as_bytes());
        sql.push('\'');
    },
};

impl MysqlZoneSource {
    pub fn from_url(url: &str, table: &str) -> Option<MysqlZoneSource> {
        let DbUrl {
            user,
            password,
            host,
            port,
            database,
        } = DbUrl::parse(url, &URL)?;
        Some(MysqlZoneSource {
            host,
            port,
            user,
            password,
            database,
            table: table.to_string(),
            rows: RowCache::default(),
        })
    }

    /// Opens a new connection every time.
    fn connect(&self) -> Result<MyConn, String> {
        let mut conn = MyConn::connect(&self.host, self.port, Duration::from_secs(10))?;
        conn.handshake(&self.user, &self.password, &self.database)?;
        Ok(conn)
    }
}

impl ZoneSource for MysqlZoneSource {
    fn check(&self) -> Result<(), String> {
        crate::endpoint::loopback_socket_addr(&self.host, self.port, "MySQL")?;
        sql::check_table(&self.table)
    }

    fn poll(&mut self) -> Result<Option<ZoneStore>, String> {
        let mut conn = self.connect()?;
        let source = self.describe();
        self.rows.poll(&source, &mut conn, &DIALECT, &self.table)
    }

    /// Leaves out the password.
    fn describe(&self) -> String {
        format!("mysql({}:{}/{})", self.host, self.port, self.database)
    }
}

impl sql::Query for MyConn {
    fn rows(&mut self, sql: &str) -> Result<Vec<(String, String)>, String> {
        self.query(sql)
    }
}

/// The packet sequence number travels with the connection, or the protocol falls out of step.
struct MyConn {
    stream: DeadlineTcp,
    /// Reset to 0 for each command.
    seq: u8,
    /// Bytes left for the handshake or the current command. Headers count too, so this also
    /// bounds the packet count.
    budget: usize,
}

impl MyConn {
    /// Loopback addresses only: a remote database would receive credentials in the clear.
    fn connect(host: &str, port: u16, timeout: Duration) -> Result<MyConn, String> {
        let deadline = Instant::now() + timeout;
        let addr = crate::endpoint::loopback_socket_addr(host, port, "MySQL")?;
        let stream = DeadlineTcp::connect(addr, deadline, None).map_err(|e| e.to_string())?;
        Ok(MyConn {
            stream,
            seq: 0,
            budget: SOURCE_BYTES,
        })
    }

    /// One payload, joined across the packets it continues into. Each packet is taken from the
    /// budget before its body is read. A mismatched sequence number means the protocol is already
    /// out of step, and continuing would read the wrong bytes as results.
    fn read_packet(&mut self) -> Result<Vec<u8>, String> {
        let mut payload = Vec::new();
        loop {
            let mut head = [0u8; 4];
            self.stream
                .read_exact(&mut head)
                .map_err(|e| e.to_string())?;
            let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
            if head[3] != self.seq {
                return Err(format!(
                    "MySQL packet sequence mismatch: expected {}, got {}",
                    self.seq, head[3]
                ));
            }
            self.seq = self.seq.wrapping_add(1);
            self.budget = self
                .budget
                .checked_sub(head.len() + len)
                .ok_or("The MySQL server sent more than the size limit allows")?;
            let start = payload.len();
            payload.resize(start + len, 0);
            self.stream
                .read_exact(&mut payload[start..])
                .map_err(|e| e.to_string())?;
            if len < MAX_PACKET_PAYLOAD {
                return Ok(payload);
            }
        }
    }

    /// Commands sent here are short and never need a continuation packet.
    fn write_packet(&mut self, body: &[u8]) -> Result<(), String> {
        if body.len() >= MAX_PACKET_PAYLOAD {
            return Err("Outgoing MySQL packet is too long for one packet".into());
        }
        let mut pkt = Vec::with_capacity(body.len() + 4);
        pkt.push((body.len() & 0xff) as u8);
        pkt.push(((body.len() >> 8) & 0xff) as u8);
        pkt.push(((body.len() >> 16) & 0xff) as u8);
        pkt.push(self.seq);
        self.seq = self.seq.wrapping_add(1);
        pkt.extend_from_slice(body);
        self.stream.write_all(&pkt).map_err(|e| e.to_string())
    }

    /// The server may demand auth method switches, so this can take several round trips; each one
    /// reads from the budget, so a server that keeps switching runs out of it. caching_sha2 full
    /// authentication is refused: it sends the password nearly in the clear, which is unsafe
    /// without TLS.
    fn handshake(&mut self, user: &str, password: &str, database: &str) -> Result<(), String> {
        let hs = self.read_packet()?;
        let (scramble, plugin) = parse_handshake(&hs)?;

        let auth = compute_auth(&plugin, password.as_bytes(), &scramble);
        let resp = build_handshake_response(user, &auth, database, &plugin);
        self.write_packet(&resp)?;

        loop {
            let pkt = self.read_packet()?;
            match pkt.first().copied() {
                Some(0x00) => return Ok(()),
                Some(0xff) => return Err(err_packet(&pkt)),
                Some(0xfe) => {
                    let mut i: usize = 1;
                    let pstart = i;
                    while i < pkt.len() && pkt[i] != 0 {
                        i += 1;
                    }
                    let new_plugin = String::from_utf8_lossy(&pkt[pstart..i]).to_string();
                    let next = i.checked_add(1).ok_or("Auth switch length calculation overflowed")?;
                    let new_scramble = trim_nul(pkt.get(next..).ok_or("Auth switch packet is too short")?);
                    let auth = compute_auth(&new_plugin, password.as_bytes(), &new_scramble);
                    self.write_packet(&auth)?;
                }
                Some(0x01) => {
                    match pkt.get(1).copied() {
                        Some(0x03) => {}
                        Some(0x04) => {
                            return Err(
                                "Full caching_sha2_password authentication is not supported over this connection; use TLS or configure the account with mysql_native_password".into(),
                            )
                        }
                        _ => {}
                    }
                }
                _ => return Err("Unexpected handshake response".into()),
            }
        }
    }

    /// Sends a query and fetches two text columns. The response is column count, column
    /// definitions, an optional EOF, rows, and a final EOF; server versions differ on the middle
    /// EOF, so that slot is checked and skipped.
    fn query(&mut self, sql: &str) -> Result<Vec<(String, String)>, String> {
        self.seq = 0;
        self.budget = SOURCE_BYTES;
        let mut body = vec![0x03u8];
        body.extend_from_slice(sql.as_bytes());
        self.write_packet(&body)?;

        let first = self.read_packet()?;
        if first.first() == Some(&0xff) {
            return Err(err_packet(&first));
        }
        if first.first() == Some(&0x00) {
            return Ok(Vec::new());
        }

        let (ncols, _) = lenenc_int(&first, 0).ok_or("Could not parse the column count")?;
        if ncols != 2 {
            return Err(format!(
                "MySQL returned {ncols} columns; the query asks for two"
            ));
        }

        for _ in 0..ncols {
            self.read_packet()?;
        }

        let mut peek = self.read_packet()?;
        let is_eof = |p: &[u8]| p.first() == Some(&0xfe) && p.len() < 9;
        if is_eof(&peek) {
            peek = self.read_packet()?;
        }

        let mut rows = Vec::new();
        let mut cur = peek;
        loop {
            if cur.first() == Some(&0xfe) && cur.len() < 9 {
                break;
            }
            if cur.first() == Some(&0xff) {
                return Err(err_packet(&cur));
            }
            let [origin, zone] = parse_text_row(&cur)?.map(Option::unwrap_or_default);
            if rows.len() >= SOURCE_ZONES {
                return Err("MySQL result exceeds the row limit".into());
            }
            rows.push((origin, zone));
            cur = self.read_packet()?;
        }
        Ok(rows)
    }
}

/// Extracts the scramble and auth plugin name from the server's first handshake. The scramble comes
/// in two separate pieces that must be joined. Every offset is checked for overflow; these bytes
/// are not yet authenticated.
fn parse_handshake(p: &[u8]) -> Result<(Vec<u8>, String), String> {
    if p.first() != Some(&0x0a) {
        return Err("Not a MySQL protocol v10 handshake".into());
    }
    let mut i = 1usize;
    let server_end = p
        .get(i..)
        .and_then(|tail| tail.iter().position(|&b| b == 0))
        .map(|n| i + n)
        .ok_or("The server version string is not terminated")?;
    i = server_end
        .checked_add(1)
        .ok_or("Handshake length calculation overflowed")?;
    i = i
        .checked_add(4)
        .ok_or("Handshake length calculation overflowed")?;

    let part1_end = i
        .checked_add(8)
        .ok_or("Handshake length calculation overflowed")?;
    let mut scramble = p
        .get(i..part1_end)
        .ok_or("Handshake is too short")?
        .to_vec();
    i = part1_end
        .checked_add(1)
        .ok_or("Handshake length calculation overflowed")?;

    let cap_low_end = i
        .checked_add(2)
        .ok_or("Handshake length calculation overflowed")?;
    if cap_low_end > p.len() {
        return Err("Handshake capability field is too short".into());
    }
    i = cap_low_end;
    if i == p.len() {
        return Ok((scramble, "mysql_native_password".into()));
    }

    let fixed_end = i
        .checked_add(6)
        .ok_or("Handshake length calculation overflowed")?;
    let fixed = p
        .get(i..fixed_end)
        .ok_or("Handshake extension is too short")?;
    let adl = fixed[5] as usize;
    i = fixed_end
        .checked_add(10)
        .ok_or("Handshake length calculation overflowed")?;
    if i > p.len() {
        return Err("Handshake reserved field is too short".into());
    }

    let available = p.len().saturating_sub(i);
    let requested = adl.saturating_sub(8).max(13);
    let part2_len = requested.min(available);
    if part2_len > 0 {
        let end = i
            .checked_add(part2_len)
            .ok_or("Handshake length calculation overflowed")?;
        scramble.extend_from_slice(&trim_nul(&p[i..end]));
        i = end;
    }

    let plugin = if i < p.len() {
        let tail = &p[i..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        String::from_utf8_lossy(&tail[..end]).to_string()
    } else {
        String::new()
    };

    Ok((
        scramble,
        if plugin.is_empty() {
            "mysql_native_password".into()
        } else {
            plugin
        },
    ))
}

/// Scramble pieces come padded with zeros.
fn trim_nul(b: &[u8]) -> Vec<u8> {
    let mut e = b.len();
    while e > 0 && b[e - 1] == 0 {
        e -= 1;
    }
    b[..e].to_vec()
}

/// An empty password gets an empty response; hashing it makes the server reject authentication.
fn compute_auth(plugin: &str, password: &[u8], scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    match plugin {
        "caching_sha2_password" => scramble_sha256(password, scramble),
        _ => scramble_native(password, scramble),
    }
}

/// mysql_native_password: SHA1(password) XOR SHA1(scramble ‖ SHA1(SHA1(password))). The server
/// stores only SHA1(SHA1(password)), so the password itself never crosses the wire.
fn scramble_native(password: &[u8], scramble: &[u8]) -> Vec<u8> {
    let h1 = sha1(password);
    let h2 = sha1(&h1);
    let mut cat = scramble.to_vec();
    cat.extend_from_slice(&h2);
    let h3 = sha1(&cat);
    h1.iter().zip(h3.iter()).map(|(a, b)| a ^ b).collect()
}

/// caching_sha2_password fast path; the concatenation order is the reverse of native. An empty
/// server cache falls back to full authentication, which this server refuses.
fn scramble_sha256(password: &[u8], scramble: &[u8]) -> Vec<u8> {
    let h1 = sha256(password);
    let h2 = sha256(&h1);
    let mut cat = h2.to_vec();
    cat.extend_from_slice(scramble);
    let h3 = sha256(&cat);
    h1.iter().zip(h3.iter()).map(|(a, b)| a ^ b).collect()
}

/// Requests only the features this server uses; enabling compression or multi-statements would mean
/// handling their response formats too.
fn build_handshake_response(user: &str, auth: &[u8], database: &str, plugin: &str) -> Vec<u8> {
    let mut caps =
        CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH | CLIENT_LONG_PASSWORD;
    if !database.is_empty() {
        caps |= CLIENT_CONNECT_WITH_DB;
    }
    let mut b = Vec::new();
    b.extend_from_slice(&caps.to_le_bytes());
    b.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    b.push(45);
    b.extend_from_slice(&[0u8; 23]);
    b.extend_from_slice(user.as_bytes());
    b.push(0);
    b.push(auth.len() as u8);
    b.extend_from_slice(auth);
    if !database.is_empty() {
        b.extend_from_slice(database.as_bytes());
        b.push(0);
    }
    b.extend_from_slice(plugin.as_bytes());
    b.push(0);
    b
}

/// Skips the SQL state when present.
fn err_packet(p: &[u8]) -> String {
    if p.len() < 3 {
        return "MySQL server returned an error".into();
    }
    let mut i = 3;
    if p.get(3) == Some(&b'#') {
        i = 9;
    }
    format!(
        "MySQL error: {}",
        String::from_utf8_lossy(&p[i.min(p.len())..])
    )
}

/// The first byte selects the form: 0xfb is the NULL marker, read as 0, and the others take the 2,
/// 3, or 8 bytes that follow. Returns the value and next position; None when bytes run out.
fn lenenc_int(b: &[u8], pos: usize) -> Option<(u64, usize)> {
    let first = *b.get(pos)?;
    match first {
        0xfb => Some((0, pos + 1)),
        0xfc => {
            let v = u16::from_le_bytes([*b.get(pos + 1)?, *b.get(pos + 2)?]) as u64;
            Some((v, pos + 3))
        }
        0xfd => {
            let v = (*b.get(pos + 1)? as u64)
                | ((*b.get(pos + 2)? as u64) << 8)
                | ((*b.get(pos + 3)? as u64) << 16);
            Some((v, pos + 4))
        }
        0xfe => {
            let mut v = 0u64;
            for k in 0..8 {
                v |= (*b.get(pos + 1 + k)? as u64) << (8 * k);
            }
            Some((v, pos + 9))
        }
        n => Some((n as u64, pos + 1)),
    }
}

/// Length arithmetic is overflow-checked: a crafted length that wraps the position would reread
/// bytes or run out of bounds. NULL is None. The server sends a column of raw bytes as it is
/// stored, and a value that is not UTF-8 is refused instead of changed.
fn parse_text_row(b: &[u8]) -> Result<[Option<String>; 2], String> {
    let mut pos: usize = 0;
    let mut column = || -> Result<Option<String>, String> {
        if b.get(pos) == Some(&0xfb) {
            pos += 1;
            return Ok(None);
        }
        let (len, np) = lenenc_int(b, pos).ok_or("Could not parse a length-encoded integer")?;
        pos = np;
        let len = usize::try_from(len).map_err(|_| "Row value length is out of range")?;
        let end = pos
            .checked_add(len)
            .ok_or("Row value length calculation overflowed")?;
        let s = b.get(pos..end).ok_or("Row value is out of range")?;
        pos = end;
        let text = std::str::from_utf8(s).map_err(|_| "A row value is not valid UTF-8")?;
        Ok(Some(text.to_string()))
    };
    Ok([column()?, column()?])
}

/// Fixed by the auth method.
fn sha1(d: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(d);
    h.finalize().into()
}

fn sha256(d: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(d);
    h.finalize().into()
}

#[cfg(test)]
#[path = "../tests/unit/mysql.rs"]
mod tests;
