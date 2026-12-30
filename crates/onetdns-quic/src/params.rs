//! QUIC transport parameters. The peer's values are untrusted: values that would cost this side are
//! capped, and a repeated parameter or a non-canonical encoding is rejected.

use crate::cid::Cid;
use crate::varint;

/// Parameter IDs from RFC 9000.
pub mod id {
    pub const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub const INITIAL_MAX_DATA: u64 = 0x04;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
    pub const MAX_ACK_DELAY: u64 = 0x0b;
    pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    pub const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    pub const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
    pub const PREFERRED_ADDRESS: u64 = 0x0d;
}

/// RFC 9000 makes a stream limit above 2^60 an error.
pub(crate) const MAX_STREAMS_LIMIT: u64 = 1 << 60;

#[derive(Debug, Clone, PartialEq, Eq)]
/// This side never moves to the preferred address. Its connection ID is still the server's sequence
/// number 1, so it counts toward the peer's connection ID limit and sequence collisions.
pub struct PreferredAddress {
    /// All zeros when unused.
    pub ipv4: std::net::SocketAddrV4,
    /// All zeros when unused.
    pub ipv6: std::net::SocketAddrV6,
    /// Never empty.
    pub cid: Cid,
    pub reset_token: [u8; 16],
}

impl PreferredAddress {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(41 + self.cid.len());
        out.extend_from_slice(&self.ipv4.ip().octets());
        out.extend_from_slice(&self.ipv4.port().to_be_bytes());
        out.extend_from_slice(&self.ipv6.ip().octets());
        out.extend_from_slice(&self.ipv6.port().to_be_bytes());
        out.push(self.cid.len() as u8);
        out.extend_from_slice(&self.cid);
        out.extend_from_slice(&self.reset_token);
        out
    }

    /// None on a wrong length or a connection ID that is empty, which RFC 9000 makes a
    /// TRANSPORT_PARAMETER_ERROR, or too long.
    fn decode(value: &[u8]) -> Option<Self> {
        let ipv4: [u8; 4] = value.get(..4)?.try_into().ok()?;
        let port4 = u16::from_be_bytes(value.get(4..6)?.try_into().ok()?);
        let ipv6: [u8; 16] = value.get(6..22)?.try_into().ok()?;
        let port6 = u16::from_be_bytes(value.get(22..24)?.try_into().ok()?);
        let (cid, reset_token) = value.get(25..)?.split_at_checked(usize::from(value[24]))?;
        let cid = Cid::new(cid).filter(|cid| !cid.is_empty())?;
        Some(Self {
            ipv4: std::net::SocketAddrV4::new(ipv4.into(), port4),
            ipv6: std::net::SocketAddrV6::new(ipv6.into(), port6, 0, 0),
            cid,
            reset_token: reset_token.try_into().ok()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportParams {
    pub original_destination_connection_id: Option<Cid>,
    pub initial_source_connection_id: Option<Cid>,
    pub retry_source_connection_id: Option<Cid>,
    pub stateless_reset_token: Option<[u8; 16]>,
    pub max_idle_timeout: u64,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay: u64,
    pub active_connection_id_limit: u64,
    pub disable_active_migration: bool,
    /// Only a server may send it.
    pub preferred_address: Option<PreferredAddress>,
}

/// RFC 9000's `ack_delay_exponent` for a peer that does not send one.
pub(crate) const DEFAULT_ACK_DELAY_EXPONENT: u64 = 3;
/// RFC 9000's `max_ack_delay` for a peer that does not send one.
pub(crate) const DEFAULT_MAX_ACK_DELAY_MS: u64 = 25;

impl Default for TransportParams {
    /// RFC 9000 defaults, used for parameters the peer omits.
    fn default() -> Self {
        Self {
            original_destination_connection_id: None,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            stateless_reset_token: None,
            max_idle_timeout: 0,
            max_udp_payload_size: 65527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
            max_ack_delay: DEFAULT_MAX_ACK_DELAY_MS,
            active_connection_id_limit: 2,
            disable_active_migration: false,
            preferred_address: None,
        }
    }
}

fn put_int(out: &mut Vec<u8>, pid: u64, value: u64) {
    varint::write(out, pid);
    varint::write(out, varint::len(value) as u64);
    varint::write(out, value);
}

fn put_bytes(out: &mut Vec<u8>, pid: u64, value: &[u8]) {
    varint::write(out, pid);
    varint::write(out, value.len() as u64);
    out.extend_from_slice(value);
}

impl TransportParams {
    /// The peer may open no unidirectional streams; HTTP/3 allows its own
    /// ([`crate::h3::PEER_UNI_STREAMS`]).
    pub fn server_defaults() -> Self {
        Self {
            max_idle_timeout: 30_000,
            max_udp_payload_size: 65527,
            initial_max_data: 1 << 20,
            initial_max_stream_data_bidi_local: varint::MAX,
            initial_max_stream_data_bidi_remote: varint::MAX,
            initial_max_stream_data_uni: varint::MAX,
            initial_max_streams_bidi: 128,
            active_connection_id_limit: 2,
            disable_active_migration: true,
            ..Default::default()
        }
    }

    /// The server's defaults, but the server may open no bidirectional streams: DoQ and DoH3
    /// servers answer on the client's streams, and HTTP/3 makes one opened by a server an error.
    /// The first window holds one DoQ answer, as the first query can go out in early data; the
    /// clients widen it to a whole answer for each query in flight.
    pub fn client_defaults() -> Self {
        Self {
            initial_max_streams_bidi: 0,
            initial_max_data: crate::doq::MAX_STREAM_BYTES as u64,
            ..Self::server_defaults()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(c) = &self.original_destination_connection_id {
            put_bytes(&mut out, id::ORIGINAL_DESTINATION_CONNECTION_ID, c);
        }
        if let Some(c) = &self.initial_source_connection_id {
            put_bytes(&mut out, id::INITIAL_SOURCE_CONNECTION_ID, c);
        }
        if let Some(c) = &self.retry_source_connection_id {
            put_bytes(&mut out, id::RETRY_SOURCE_CONNECTION_ID, c);
        }
        if let Some(token) = &self.stateless_reset_token {
            put_bytes(&mut out, id::STATELESS_RESET_TOKEN, token);
        }
        put_int(&mut out, id::MAX_IDLE_TIMEOUT, self.max_idle_timeout);
        put_int(
            &mut out,
            id::MAX_UDP_PAYLOAD_SIZE,
            self.max_udp_payload_size,
        );
        put_int(&mut out, id::INITIAL_MAX_DATA, self.initial_max_data);
        put_int(
            &mut out,
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
        );
        put_int(
            &mut out,
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
        );
        put_int(
            &mut out,
            id::INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
        );
        put_int(
            &mut out,
            id::INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
        );
        put_int(
            &mut out,
            id::INITIAL_MAX_STREAMS_UNI,
            self.initial_max_streams_uni,
        );
        put_int(&mut out, id::ACK_DELAY_EXPONENT, self.ack_delay_exponent);
        put_int(&mut out, id::MAX_ACK_DELAY, self.max_ack_delay);
        put_int(
            &mut out,
            id::ACTIVE_CONNECTION_ID_LIMIT,
            self.active_connection_id_limit,
        );
        if self.disable_active_migration {
            varint::write(&mut out, id::DISABLE_ACTIVE_MIGRATION);
            varint::write(&mut out, 0);
        }
        if let Some(address) = &self.preferred_address {
            put_bytes(&mut out, id::PREFERRED_ADDRESS, &address.encode());
        }
        out
    }

    /// A repeated parameter this side reads is rejected: which value applies is undefined, and
    /// implementations that pick differently can be played against each other. Non-canonical
    /// integers are rejected for the same reason.
    ///
    /// None on malformed input or an out-of-range value.
    pub fn decode(buf: &[u8]) -> Option<TransportParams> {
        let mut tp = TransportParams::default();
        let mut pos = 0usize;
        let mut seen = 0u32;
        while pos < buf.len() {
            let (pid, n) = varint::read(buf.get(pos..)?)?;
            pos = pos.checked_add(n)?;
            // Only an ID this side does not read has no bit.
            let bit = 1u32
                .checked_shl(u32::try_from(pid).unwrap_or(u32::MAX))
                .unwrap_or(0);
            if seen & bit != 0 {
                return None;
            }
            seen |= bit;
            let (len, n) = varint::read(buf.get(pos..)?)?;
            pos = pos.checked_add(n)?;
            let len = usize::try_from(len).ok()?;
            let end = pos.checked_add(len)?;
            let value = buf.get(pos..end)?;
            pos = end;

            let as_int = || -> Option<u64> {
                let (value_int, consumed) = varint::read(value)?;
                (consumed == value.len()).then_some(value_int)
            };
            match pid {
                id::ORIGINAL_DESTINATION_CONNECTION_ID => {
                    tp.original_destination_connection_id = Some(Cid::new(value)?);
                }
                id::INITIAL_SOURCE_CONNECTION_ID => {
                    tp.initial_source_connection_id = Some(Cid::new(value)?);
                }
                id::RETRY_SOURCE_CONNECTION_ID => {
                    tp.retry_source_connection_id = Some(Cid::new(value)?);
                }
                id::STATELESS_RESET_TOKEN => {
                    tp.stateless_reset_token = Some(value.try_into().ok()?);
                }
                id::MAX_IDLE_TIMEOUT => tp.max_idle_timeout = as_int()?,
                id::MAX_UDP_PAYLOAD_SIZE => {
                    // RFC 9000 rejects only values below 1200; larger ones are clamped to the UDP
                    // maximum, 65527.
                    let v = as_int()?;
                    if v < 1200 {
                        return None;
                    }
                    tp.max_udp_payload_size = v.min(65527);
                }

                id::INITIAL_MAX_DATA => tp.initial_max_data = as_int()?,
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    tp.initial_max_stream_data_bidi_local = as_int()?;
                }
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    tp.initial_max_stream_data_bidi_remote = as_int()?;
                }
                id::INITIAL_MAX_STREAM_DATA_UNI => tp.initial_max_stream_data_uni = as_int()?,
                id::INITIAL_MAX_STREAMS_BIDI => {
                    let v = as_int()?;
                    if v > MAX_STREAMS_LIMIT {
                        return None;
                    }
                    tp.initial_max_streams_bidi = v;
                }
                id::INITIAL_MAX_STREAMS_UNI => {
                    let v = as_int()?;
                    if v > MAX_STREAMS_LIMIT {
                        return None;
                    }
                    tp.initial_max_streams_uni = v;
                }
                id::ACK_DELAY_EXPONENT => {
                    let v = as_int()?;
                    if v > 20 {
                        return None;
                    }
                    tp.ack_delay_exponent = v;
                }
                id::MAX_ACK_DELAY => {
                    let v = as_int()?;
                    if v >= (1 << 14) {
                        return None;
                    }
                    tp.max_ack_delay = v;
                }
                id::ACTIVE_CONNECTION_ID_LIMIT => {
                    // RFC 9000 rejects only values below 2. This side issues just the handshake
                    // connection ID, so a large limit costs nothing.
                    let v = as_int()?;
                    if v < 2 {
                        return None;
                    }
                    tp.active_connection_id_limit = v;
                }
                id::DISABLE_ACTIVE_MIGRATION => {
                    if !value.is_empty() {
                        return None;
                    }
                    tp.disable_active_migration = true;
                }
                id::PREFERRED_ADDRESS => {
                    tp.preferred_address = Some(PreferredAddress::decode(value)?);
                }
                _ => {}
            }
        }
        Some(tp)
    }
}

#[cfg(test)]
#[path = "../tests/unit/params.rs"]
mod tests;
