use std::borrow::Cow;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use onetdns_proto::name::MAX_NAME_LEN;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_proto::{DnsClass, Message, Name, ProtoError, RData, Record, RecordType, Writer};

pub const TSIG_TYPE: u16 = 250;

pub const ALG_HMAC_SHA256: &str = "hmac-sha256";

pub const TSIG_ERROR_BADSIG: u16 = 16;

pub const TSIG_ERROR_BADKEY: u16 = 17;

pub const TSIG_ERROR_BADTIME: u16 = 18;

/// RFC 8945 recommends 300; the peer chooses its fudge, so a larger one is not trusted.
const MAX_FUDGE_SECONDS: u16 = 300;

const ALG_HMAC_SHA256_WIRE: &[u8] = b"\x0bhmac-sha256\0";

const MAX_MAC_LEN: usize = 32;

/// Name, fixed fields, then algorithm, time, fudge, MAC size, MAC, original ID, error, other.
pub const MAX_REQUEST_TSIG_LEN: usize =
    MAX_NAME_LEN + 10 + ALG_HMAC_SHA256_WIRE.len() + 6 + 2 + 2 + MAX_MAC_LEN + 2 + 2 + 2;

#[derive(Clone)]
pub struct TsigKey {
    pub name: Name,
    secret: Arc<Zeroizing<Vec<u8>>>,
}

impl TsigKey {
    /// 128 bits, the strength of AES-128.
    pub const MIN_SECRET_BYTES: usize = 16;

    pub fn new(name: Name, secret: Vec<u8>) -> Option<TsigKey> {
        let secret = Zeroizing::new(secret);
        if secret.len() < Self::MIN_SECRET_BYTES {
            return None;
        }
        Some(TsigKey {
            name,
            secret: Arc::new(secret),
        })
    }

    pub fn from_base64(name: &str, secret_b64: &str) -> Option<TsigKey> {
        Self::new(Name::from_str(name).ok()?, b64_decode(secret_b64)?)
    }

    pub fn signature_bytes(&self) -> usize {
        self.record_bytes(MAX_MAC_LEN, 0)
    }

    fn record_bytes(&self, mac: usize, other: usize) -> usize {
        self.name.as_uncompressed_wire().len() + 10 + rdata_bytes(mac, other)
    }
}

fn rdata_bytes(mac: usize, other: usize) -> usize {
    ALG_HMAC_SHA256_WIRE.len() + 6 + 2 + 2 + mac + 2 + 2 + 2 + other
}

impl PartialEq for TsigKey {
    fn eq(&self, other: &Self) -> bool {
        self.name.eq_ignore_case(&other.name) && ct_eq(&self.secret, &other.secret)
    }
}

impl Eq for TsigKey {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsigError {
    Missing,

    BadKey,

    BadSig,

    BadTime { peer: u64, local: u64 },

    BadAlg,

    InvalidMessage,
}

impl std::fmt::Display for TsigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Missing => f.write_str("no TSIG record"),
            Self::BadKey => f.write_str("signed with a different key"),
            Self::BadSig => f.write_str("the MAC does not match"),
            Self::BadTime { peer, local } => {
                let peer_time = onetdns_core::log::format_utc(peer);
                match peer.cmp(&local) {
                    std::cmp::Ordering::Greater => write!(
                        f,
                        "the peer's clock reads {peer_time}, {} seconds ahead of ours",
                        peer - local
                    ),
                    std::cmp::Ordering::Less => write!(
                        f,
                        "the peer's clock reads {peer_time}, {} seconds behind ours",
                        local - peer
                    ),
                    std::cmp::Ordering::Equal => {
                        write!(f, "the peer's clock reads {peer_time}, the same as ours")
                    }
                }
            }
            Self::BadAlg => f.write_str("signed with an algorithm other than HMAC-SHA256"),
            Self::InvalidMessage => f.write_str("malformed TSIG record"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsigRecordData {
    key_name: Name,
    algorithm: Name,
    time_signed: u64,
    fudge: u16,
    mac: Vec<u8>,
    /// Keeps the MAC valid when a forwarder changes the ID.
    original_id: u16,
    error: u16,
    other: Vec<u8>,
}

impl TsigRecordData {
    pub fn key_name(&self) -> &Name {
        &self.key_name
    }

    pub fn algorithm(&self) -> &Name {
        &self.algorithm
    }

    pub fn time_signed(&self) -> u64 {
        self.time_signed
    }

    pub fn fudge(&self) -> u16 {
        self.fudge
    }

    pub fn mac(&self) -> &[u8] {
        &self.mac
    }

    pub fn original_id(&self) -> u16 {
        self.original_id
    }

    pub fn error(&self) -> u16 {
        self.error
    }

    pub fn other(&self) -> &[u8] {
        &self.other
    }
}

/// A type of its own, so a path that forgets to verify does not compile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTsig(TsigRecordData);

impl VerifiedTsig {
    pub fn mac(&self) -> &[u8] {
        self.0.mac()
    }

    /// RFC 8945 lets a MAC be cut to half unsigned, so a replay can carry a shorter one.
    pub fn replay_key(&self) -> &[u8] {
        &self.0.mac[..MAX_MAC_LEN / 2]
    }

    pub fn valid_until(&self) -> u64 {
        self.0.time_signed.saturating_add(time_window(self.0.fudge))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireVerification {
    Valid {
        stripped: Vec<u8>,
        tsig: VerifiedTsig,
    },
    BadTime {
        stripped: Vec<u8>,
        tsig: VerifiedTsig,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsignedTsigError {
    BadSig,
    BadKey,
}

impl UnsignedTsigError {
    fn code(self) -> u16 {
        match self {
            Self::BadSig => TSIG_ERROR_BADSIG,
            Self::BadKey => TSIG_ERROR_BADKEY,
        }
    }
}

struct TsigData {
    algorithm: Name,
    time_signed: u64,
    fudge: u16,
    mac: Vec<u8>,
    original_id: u16,
    error: u16,
    other: Vec<u8>,
}

pub fn sign_message(
    msg: &mut Message,
    key: &TsigKey,
    now: u64,
    request_mac: Option<&[u8]>,
) -> Result<Vec<u8>, ProtoError> {
    let original_id = msg.header.id;
    sign_message_fields(msg, key, now, 300, 0, &[], request_mac, original_id)
}

/// A forwarder may change the ID, but the peer computes the MAC with the ID it sent.
pub fn sign_response_message(
    msg: &mut Message,
    key: &TsigKey,
    now: u64,
    request: &VerifiedTsig,
) -> Result<Vec<u8>, ProtoError> {
    sign_message_fields(
        msg,
        key,
        now,
        300,
        0,
        &[],
        Some(request.0.mac()),
        request.0.original_id,
    )
}

/// The peer verifies this only inside its own window, so the request's time goes back.
pub fn sign_badtime_response(
    msg: &mut Message,
    key: &TsigKey,
    request: &VerifiedTsig,
    server_now: u64,
) -> Result<Vec<u8>, ProtoError> {
    let other = time48(server_now);
    sign_message_fields(
        msg,
        key,
        request.0.time_signed,
        request.0.fudge,
        TSIG_ERROR_BADTIME,
        &other,
        Some(request.0.mac()),
        request.0.original_id,
    )
}

pub fn append_unsigned_error(
    msg: &mut Message,
    request: &TsigRecordData,
    error: UnsignedTsigError,
) {
    msg.additionals.push(tsig_record_fields(
        request.key_name.clone(),
        request.algorithm.clone(),
        request.time_signed,
        request.fudge,
        &[],
        request.original_id,
        error.code(),
        &[],
    ));
}

/// RFC 8945: a later message's MAC covers the previous MAC and the timers.
pub fn sign_subsequent(
    msg: &mut Message,
    key: &TsigKey,
    now: u64,
    prior_mac: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    let wire = msg.try_encode()?;
    let mac = compute_mac_timers(&wire, key, now, 300, prior_mac);
    msg.additionals
        .push(tsig_record(key, now, 300, &mac, msg.header.id, 0));
    Ok(mac)
}

pub fn sign_response_subsequent(
    msg: &mut Message,
    key: &TsigKey,
    now: u64,
    prior_mac: &[u8],
    request: &VerifiedTsig,
) -> Result<Vec<u8>, ProtoError> {
    let mut wire = msg.try_encode()?;
    wire[0..2].copy_from_slice(&request.0.original_id.to_be_bytes());
    let mac = compute_mac_timers(&wire, key, now, 300, prior_mac);
    msg.additionals
        .push(tsig_record(key, now, 300, &mac, request.0.original_id, 0));
    Ok(mac)
}

pub fn sign_wire(
    writer: &mut Writer,
    key: &TsigKey,
    now: u64,
    request_mac: Option<&[u8]>,
) -> Result<Vec<u8>, ProtoError> {
    let mac = compute_mac(&writer.buf, key, now, 300, 0, &[], request_mac);
    let original_id = writer
        .buf
        .get(0..2)
        .map(|id| u16::from_be_bytes([id[0], id[1]]))
        .unwrap_or(0);
    append_tsig_wire(writer, key, now, 300, &mac, original_id, 0, &[])?;
    Ok(mac)
}

pub fn sign_response_wire(
    writer: &mut Writer,
    key: &TsigKey,
    now: u64,
    request: &VerifiedTsig,
) -> Result<Vec<u8>, ProtoError> {
    let digest_wire = original_id_wire(&writer.buf, request.0.original_id);
    let mac = compute_mac(&digest_wire, key, now, 300, 0, &[], Some(request.0.mac()));
    append_tsig_wire(writer, key, now, 300, &mac, request.0.original_id, 0, &[])?;
    Ok(mac)
}

pub fn sign_wire_subsequent(
    writer: &mut Writer,
    key: &TsigKey,
    now: u64,
    prior_mac: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    let mac = compute_mac_timers(&writer.buf, key, now, 300, prior_mac);
    let original_id = writer
        .buf
        .get(0..2)
        .map(|id| u16::from_be_bytes([id[0], id[1]]))
        .unwrap_or(0);
    append_tsig_wire(writer, key, now, 300, &mac, original_id, 0, &[])?;
    Ok(mac)
}

pub fn sign_response_wire_subsequent(
    writer: &mut Writer,
    key: &TsigKey,
    now: u64,
    prior_mac: &[u8],
    request: &VerifiedTsig,
) -> Result<Vec<u8>, ProtoError> {
    let digest_wire = original_id_wire(&writer.buf, request.0.original_id);
    let mac = compute_mac_timers(&digest_wire, key, now, 300, prior_mac);
    append_tsig_wire(writer, key, now, 300, &mac, request.0.original_id, 0, &[])?;
    Ok(mac)
}

/// Cut as bytes: encoding again could compress names differently and break the MAC.
pub fn verify_wire_subsequent(
    wire: &[u8],
    key: &TsigKey,
    now: u64,
    prior_mac: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), TsigError> {
    let (tsig_off, owner, class, ttl, rdata) =
        scan_last_additional(wire).ok_or(TsigError::Missing)?;
    if class != DnsClass(255) || ttl != 0 {
        return Err(TsigError::InvalidMessage);
    }
    if !owner.eq_ignore_case(&key.name) {
        return Err(TsigError::BadKey);
    }
    let data =
        parse_tsig_rdata(&RData::Unknown(TSIG_TYPE, rdata)).ok_or(TsigError::InvalidMessage)?;
    validate_tsig_data(&data, wire[2] & 0x80 != 0)?;
    let alg = Name::from_str(ALG_HMAC_SHA256).map_err(|_| TsigError::BadAlg)?;
    if !data.algorithm.eq_ignore_case(&alg) {
        return Err(TsigError::BadAlg);
    }
    validate_hmac_sha256_mac(&data, wire[2] & 0x80 != 0)?;
    let mut digest_wire = wire[..tsig_off].to_vec();
    digest_wire[0..2].copy_from_slice(&data.original_id.to_be_bytes());
    let ar = u16::from_be_bytes([wire[10], wire[11]]).saturating_sub(1);
    digest_wire[10..12].copy_from_slice(&ar.to_be_bytes());
    let expect = compute_mac_timers(&digest_wire, key, data.time_signed, data.fudge, prior_mac);
    if !mac_matches(&expect, &data.mac) {
        return Err(TsigError::BadSig);
    }
    check_time(data.time_signed, data.fudge, now)?;
    Ok((digest_wire, data.mac))
}

pub fn verify_message(
    msg: &Message,
    key: &TsigKey,
    now: u64,
    request_mac: Option<&[u8]>,
) -> Result<(Message, Vec<u8>), TsigError> {
    let (pos, rec) = find_tsig(msg).ok_or(TsigError::Missing)?;
    if rec.class != DnsClass(255) || rec.ttl != 0 {
        return Err(TsigError::InvalidMessage);
    }
    if !rec.name.eq_ignore_case(&key.name) {
        return Err(TsigError::BadKey);
    }
    let data = parse_tsig_rdata(&rec.rdata).ok_or(TsigError::InvalidMessage)?;
    validate_tsig_data(&data, msg.header.response)?;
    let alg = Name::from_str(ALG_HMAC_SHA256).map_err(|_| TsigError::BadAlg)?;
    if !data.algorithm.eq_ignore_case(&alg) {
        return Err(TsigError::BadAlg);
    }
    validate_hmac_sha256_mac(&data, msg.header.response)?;

    let mut stripped = msg.clone();
    stripped.additionals.remove(pos);
    stripped.header.id = data.original_id;
    let wire = stripped
        .try_encode()
        .map_err(|_| TsigError::InvalidMessage)?;
    let expect = compute_mac(
        &wire,
        key,
        data.time_signed,
        data.fudge,
        data.error,
        &data.other,
        request_mac,
    );
    if !mac_matches(&expect, &data.mac) {
        return Err(TsigError::BadSig);
    }
    check_peer_time(data.error, &data.other, now)?;
    check_time(data.time_signed, data.fudge, now)?;
    Ok((stripped, data.mac))
}

pub fn verify_wire(
    wire: &[u8],
    key: &TsigKey,
    now: u64,
    request_mac: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), TsigError> {
    let (WireVerification::Valid { stripped, tsig } | WireVerification::BadTime { stripped, tsig }) =
        verify_wire_detailed(wire, key, now, request_mac)?;
    check_peer_time(tsig.0.error, &tsig.0.other, now)?;
    check_time(tsig.0.time_signed, tsig.0.fudge, now)?;
    Ok((stripped, tsig.0.mac))
}

pub fn verify_wire_detailed(
    wire: &[u8],
    key: &TsigKey,
    now: u64,
    request_mac: Option<&[u8]>,
) -> Result<WireVerification, TsigError> {
    let (tsig_off, owner, class, ttl, rdata) =
        scan_last_additional(wire).ok_or(TsigError::Missing)?;
    if class != DnsClass(255) || ttl != 0 {
        return Err(TsigError::InvalidMessage);
    }
    if !owner.eq_ignore_case(&key.name) {
        return Err(TsigError::BadKey);
    }
    let data =
        parse_tsig_rdata(&RData::Unknown(TSIG_TYPE, rdata)).ok_or(TsigError::InvalidMessage)?;
    validate_tsig_data(&data, wire[2] & 0x80 != 0)?;
    let alg = Name::from_str(ALG_HMAC_SHA256).map_err(|_| TsigError::BadAlg)?;
    if !data.algorithm.eq_ignore_case(&alg) {
        return Err(TsigError::BadAlg);
    }
    validate_hmac_sha256_mac(&data, wire[2] & 0x80 != 0)?;

    let mut digest_wire = wire[..tsig_off].to_vec();
    digest_wire[0..2].copy_from_slice(&data.original_id.to_be_bytes());
    let ar = u16::from_be_bytes([wire[10], wire[11]]).saturating_sub(1);
    digest_wire[10..12].copy_from_slice(&ar.to_be_bytes());
    let expect = compute_mac(
        &digest_wire,
        key,
        data.time_signed,
        data.fudge,
        data.error,
        &data.other,
        request_mac,
    );
    if !mac_matches(&expect, &data.mac) {
        return Err(TsigError::BadSig);
    }
    let time_valid = check_time(data.time_signed, data.fudge, now).is_ok();
    let tsig = VerifiedTsig(record_data(owner, data));
    if time_valid {
        Ok(WireVerification::Valid {
            stripped: digest_wire,
            tsig,
        })
    } else {
        Ok(WireVerification::BadTime {
            stripped: digest_wire,
            tsig,
        })
    }
}

pub fn peek_key_name(msg: &Message) -> Option<Name> {
    find_tsig(msg).map(|(_, r)| r.name.clone())
}

/// Also where the standard forbids it, or a misplaced TSIG would pass as unsigned.
pub fn contains_tsig(msg: &Message) -> bool {
    msg.answers
        .iter()
        .chain(&msg.authorities)
        .chain(&msg.additionals)
        .any(|record| record.rtype.0 == TSIG_TYPE)
}

pub fn request_data(msg: &Message) -> Result<TsigRecordData, TsigError> {
    message_tsig_data(msg, false)
}

pub fn response_data(msg: &Message) -> Result<TsigRecordData, TsigError> {
    message_tsig_data(msg, true)
}

fn message_tsig_data(msg: &Message, response: bool) -> Result<TsigRecordData, TsigError> {
    if msg.header.response != response {
        return Err(TsigError::InvalidMessage);
    }
    let (_, record) = find_tsig(msg).ok_or(TsigError::Missing)?;
    if record.class != DnsClass(255) || record.ttl != 0 {
        return Err(TsigError::InvalidMessage);
    }
    let data = parse_tsig_rdata(&record.rdata).ok_or(TsigError::InvalidMessage)?;
    validate_tsig_data(&data, response)?;
    Ok(record_data(record.name.clone(), data))
}

fn record_data(key_name: Name, data: TsigData) -> TsigRecordData {
    TsigRecordData {
        key_name,
        algorithm: data.algorithm,
        time_signed: data.time_signed,
        fudge: data.fudge,
        mac: data.mac,
        original_id: data.original_id,
        error: data.error,
        other: data.other,
    }
}

fn find_tsig(msg: &Message) -> Option<(usize, &Record)> {
    if msg
        .answers
        .iter()
        .chain(&msg.authorities)
        .any(|record| record.rtype.0 == TSIG_TYPE)
    {
        return None;
    }
    let mut records = msg
        .additionals
        .iter()
        .enumerate()
        .filter(|(_, record)| record.rtype.0 == TSIG_TYPE);
    let found = records.next()?;
    if records.next().is_some() || found.0 + 1 != msg.additionals.len() {
        return None;
    }
    Some(found)
}

fn parse_tsig_rdata(rdata: &RData) -> Option<TsigData> {
    let raw = match rdata {
        RData::Unknown(t, raw) if *t == TSIG_TYPE => raw,
        _ => return None,
    };
    let (algorithm, mut i) = read_uncompressed_name(raw, 0)?;
    if raw.len() < i + 10 {
        return None;
    }
    let time_signed = read_time48(&raw[i..i + 6]);
    let fudge = u16::from_be_bytes([raw[i + 6], raw[i + 7]]);
    let mac_len = u16::from_be_bytes([raw[i + 8], raw[i + 9]]) as usize;
    i += 10;
    if raw.len() < i + mac_len + 6 {
        return None;
    }
    let mac = raw[i..i + mac_len].to_vec();
    i += mac_len;
    let original_id = u16::from_be_bytes([raw[i], raw[i + 1]]);
    let error = u16::from_be_bytes([raw[i + 2], raw[i + 3]]);
    let other_len = u16::from_be_bytes([raw[i + 4], raw[i + 5]]) as usize;
    i += 6;
    if raw.len() != i + other_len {
        return None;
    }
    let other = raw[i..i + other_len].to_vec();
    Some(TsigData {
        algorithm,
        time_signed,
        fudge,
        mac,
        original_id,
        error,
        other,
    })
}

/// Only after the MAC matched: others must not learn this clock.
fn check_time(time_signed: u64, fudge: u16, now: u64) -> Result<(), TsigError> {
    if now.abs_diff(time_signed) > time_window(fudge) {
        return Err(TsigError::BadTime {
            peer: time_signed,
            local: now,
        });
    }
    Ok(())
}

fn time_window(fudge: u16) -> u64 {
    u64::from(fudge.min(MAX_FUDGE_SECONDS))
}

fn check_peer_time(error: u16, other: &[u8], now: u64) -> Result<(), TsigError> {
    if error == TSIG_ERROR_BADTIME {
        return Err(TsigError::BadTime {
            peer: read_time48(other),
            local: now,
        });
    }
    Ok(())
}

fn validate_tsig_data(data: &TsigData, response: bool) -> Result<(), TsigError> {
    if !response && data.error != 0 {
        return Err(TsigError::InvalidMessage);
    }
    if response {
        if data.error == 18 {
            if data.other.len() != 6 {
                return Err(TsigError::InvalidMessage);
            }
        } else if !data.other.is_empty() {
            return Err(TsigError::InvalidMessage);
        }
    }
    Ok(())
}

fn validate_hmac_sha256_mac(data: &TsigData, response: bool) -> Result<(), TsigError> {
    let len = data.mac.len();
    if response && len == 0 && matches!(data.error, TSIG_ERROR_BADSIG | TSIG_ERROR_BADKEY) {
        return Ok(());
    }
    if !(MAX_MAC_LEN / 2..=MAX_MAC_LEN).contains(&len) {
        return Err(TsigError::InvalidMessage);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_message_fields(
    msg: &mut Message,
    key: &TsigKey,
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
    request_mac: Option<&[u8]>,
    original_id: u16,
) -> Result<Vec<u8>, ProtoError> {
    let mut wire = msg.try_encode()?;
    wire[0..2].copy_from_slice(&original_id.to_be_bytes());
    let mac = compute_mac(&wire, key, time_signed, fudge, error, other, request_mac);
    msg.additionals.push(tsig_record_fields(
        key.name.clone(),
        Name::from_str(ALG_HMAC_SHA256).expect("TSIG algorithm name must be a valid DNS name"),
        time_signed,
        fudge,
        &mac,
        original_id,
        error,
        other,
    ));
    Ok(mac)
}

fn tsig_record(
    key: &TsigKey,
    now: u64,
    fudge: u16,
    mac: &[u8],
    original_id: u16,
    error: u16,
) -> Record {
    tsig_record_fields(
        key.name.clone(),
        Name::from_str(ALG_HMAC_SHA256).expect("TSIG algorithm name must be a valid DNS name"),
        now,
        fudge,
        mac,
        original_id,
        error,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn tsig_record_fields(
    key_name: Name,
    algorithm: Name,
    now: u64,
    fudge: u16,
    mac: &[u8],
    original_id: u16,
    error: u16,
    other: &[u8],
) -> Record {
    let mut rdata = Vec::new();
    push_canonical_name(&mut rdata, &algorithm);
    rdata.extend_from_slice(&time48(now));
    rdata.extend_from_slice(&fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(mac);
    rdata.extend_from_slice(&original_id.to_be_bytes());
    rdata.extend_from_slice(&error.to_be_bytes());
    rdata.extend_from_slice(&(other.len() as u16).to_be_bytes());
    rdata.extend_from_slice(other);
    Record {
        name: key_name,
        rtype: RecordType(TSIG_TYPE),
        class: DnsClass(255),
        ttl: 0,
        rdata: RData::Unknown(TSIG_TYPE, rdata),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_tsig_wire(
    writer: &mut Writer,
    key: &TsigKey,
    now: u64,
    fudge: u16,
    mac: &[u8],
    original_id: u16,
    error: u16,
    other: &[u8],
) -> Result<(), ProtoError> {
    if writer.buf.len() < 12 {
        return Err(ProtoError::Message("No DNS header to add TSIG to".into()));
    }
    let arcount = u16::from_be_bytes([writer.buf[10], writer.buf[11]]);
    let Some(next_arcount) = arcount.checked_add(1) else {
        return Err(ProtoError::Message("No section space to add TSIG".into()));
    };
    let additional = key.record_bytes(mac.len(), other.len());
    if writer.buf.len().saturating_add(additional) > MAX_DNS_WIRE_LEN {
        return Err(ProtoError::Message(
            "Adding TSIG would exceed the DNS message size limit".into(),
        ));
    }

    writer.buf[10..12].copy_from_slice(&next_arcount.to_be_bytes());
    push_canonical_name_writer(writer, &key.name);
    writer.push_u16(TSIG_TYPE);
    writer.push_u16(255);
    writer.push_u32(0);
    writer.push_u16(rdata_bytes(mac.len(), other.len()) as u16);
    writer.push_bytes(ALG_HMAC_SHA256_WIRE);
    writer.push_bytes(&time48(now));
    writer.push_u16(fudge);
    writer.push_u16(mac.len() as u16);
    writer.push_bytes(mac);
    writer.push_u16(original_id);
    writer.push_u16(error);
    writer.push_u16(other.len() as u16);
    writer.push_bytes(other);
    if writer.is_failed() {
        return Err(ProtoError::Message("Could not append TSIG".into()));
    }
    Ok(())
}

fn original_id_wire(wire: &[u8], original_id: u16) -> Cow<'_, [u8]> {
    let id = original_id.to_be_bytes();
    if wire.get(0..2) == Some(id.as_slice()) {
        Cow::Borrowed(wire)
    } else if wire.len() >= 2 {
        let mut patched = wire.to_vec();
        patched[0..2].copy_from_slice(&id);
        Cow::Owned(patched)
    } else {
        Cow::Borrowed(wire)
    }
}

/// The length in front of the request MAC keeps two splits of the bytes from being equal.
fn compute_mac(
    digest_wire: &[u8],
    key: &TsigKey,
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
    request_mac: Option<&[u8]>,
) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key.secret.as_slice())
        .expect("HMAC key length must match the algorithm");
    if let Some(rm) = request_mac {
        h.update(&(rm.len() as u16).to_be_bytes());
        h.update(rm);
    }
    h.update(digest_wire);

    let mut vars = Vec::new();
    push_canonical_name(&mut vars, &key.name);
    vars.extend_from_slice(&255u16.to_be_bytes());
    vars.extend_from_slice(&0u32.to_be_bytes());
    vars.extend_from_slice(ALG_HMAC_SHA256_WIRE);
    vars.extend_from_slice(&time48(time_signed));
    vars.extend_from_slice(&fudge.to_be_bytes());
    vars.extend_from_slice(&error.to_be_bytes());
    vars.extend_from_slice(&(other.len() as u16).to_be_bytes());
    vars.extend_from_slice(other);
    h.update(&vars);
    h.finalize().into_bytes().to_vec()
}

fn compute_mac_timers(
    digest_wire: &[u8],
    key: &TsigKey,
    time_signed: u64,
    fudge: u16,
    prior_mac: &[u8],
) -> Vec<u8> {
    let mut h = Hmac::<Sha256>::new_from_slice(key.secret.as_slice())
        .expect("HMAC key length must match the algorithm");
    h.update(&(prior_mac.len() as u16).to_be_bytes());
    h.update(prior_mac);
    h.update(digest_wire);
    h.update(&time48(time_signed));
    h.update(&fudge.to_be_bytes());
    h.finalize().into_bytes().to_vec()
}

fn push_canonical_name(out: &mut Vec<u8>, name: &Name) {
    for label in name.labels() {
        out.push(label.len() as u8);
        out.extend(label.iter().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
}

fn push_canonical_name_writer(out: &mut Writer, name: &Name) {
    for label in name.labels() {
        out.push_u8(label.len() as u8);
        for byte in label {
            out.push_u8(byte.to_ascii_lowercase());
        }
    }
    out.push_u8(0);
}

fn time48(t: u64) -> [u8; 6] {
    [
        (t >> 40) as u8,
        (t >> 32) as u8,
        (t >> 24) as u8,
        (t >> 16) as u8,
        (t >> 8) as u8,
        t as u8,
    ]
}

fn read_time48(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |time, &byte| (time << 8) | u64::from(byte))
}

/// No early return: timing would give the MAC away byte by byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

fn mac_matches(expected: &[u8], received: &[u8]) -> bool {
    !received.is_empty()
        && received.len() <= expected.len()
        && ct_eq(&expected[..received.len()], received)
}

fn read_uncompressed_name(buf: &[u8], mut i: usize) -> Option<(Name, usize)> {
    let start = i;
    loop {
        let len = *buf.get(i)? as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        i += 1 + len;
        if i > buf.len() {
            return None;
        }
    }
    let name = parse_name_bytes(&buf[start..i])?;
    Some((name, i))
}

fn parse_name_bytes(b: &[u8]) -> Option<Name> {
    let mut s = String::new();
    let mut i = 0;
    while i < b.len() {
        let len = b[i] as usize;
        if len == 0 {
            break;
        }
        if !s.is_empty() {
            s.push('.');
        }
        s.push_str(std::str::from_utf8(b.get(i + 1..i + 1 + len)?).ok()?);
        i += 1 + len;
    }
    if s.is_empty() {
        return Some(Name::root());
    }
    Name::from_str(&s).ok()
}

fn scan_last_additional(wire: &[u8]) -> Option<(usize, Name, DnsClass, u32, Vec<u8>)> {
    if wire.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let an = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let ns = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let ar = u16::from_be_bytes([wire[10], wire[11]]) as usize;
    if ar == 0 {
        return None;
    }
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(wire, i)?;
        i += 4;
    }
    for _ in 0..(an + ns + ar - 1) {
        let name_end = skip_name(wire, i)?;
        let rtype = u16::from_be_bytes([*wire.get(name_end)?, *wire.get(name_end + 1)?]);
        if rtype == TSIG_TYPE {
            return None;
        }
        i = skip_record(wire, i)?;
    }
    let tsig_off = i;

    let name_end = skip_name(wire, i)?;
    let rtype = u16::from_be_bytes([*wire.get(name_end)?, *wire.get(name_end + 1)?]);
    if rtype != TSIG_TYPE {
        return None;
    }
    let class = DnsClass(u16::from_be_bytes([
        *wire.get(name_end + 2)?,
        *wire.get(name_end + 3)?,
    ]));
    let ttl = u32::from_be_bytes([
        *wire.get(name_end + 4)?,
        *wire.get(name_end + 5)?,
        *wire.get(name_end + 6)?,
        *wire.get(name_end + 7)?,
    ]);
    let rdlen = u16::from_be_bytes([*wire.get(name_end + 8)?, *wire.get(name_end + 9)?]) as usize;
    let rdata_start = name_end + 10;
    let rdata_end = rdata_start.checked_add(rdlen)?;
    if rdata_end != wire.len() {
        return None;
    }
    let rdata = wire.get(rdata_start..rdata_end)?.to_vec();
    let owner = owner_name(wire, i)?;
    Some((tsig_off, owner, class, ttl, rdata))
}

fn owner_name(wire: &[u8], mut i: usize) -> Option<Name> {
    let mut labels: Vec<String> = Vec::new();
    let mut hops = 0;
    loop {
        let len = *wire.get(i)? as usize;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *wire.get(i + 1)? as usize;
            if ptr >= i || hops > 32 {
                return None;
            }
            i = ptr;
            hops += 1;
            continue;
        }
        labels.push(
            std::str::from_utf8(wire.get(i + 1..i + 1 + len)?)
                .ok()?
                .to_string(),
        );
        i += 1 + len;
    }
    if labels.is_empty() {
        return Some(Name::root());
    }
    Name::from_str(&labels.join(".")).ok()
}

fn skip_name(wire: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *wire.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + len;
    }
}

fn skip_record(wire: &[u8], i: usize) -> Option<usize> {
    let i = skip_name(wire, i)?;
    let rdlen = u16::from_be_bytes([*wire.get(i + 8)?, *wire.get(i + 9)?]) as usize;
    Some(i + 10 + rdlen)
}

pub fn b64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(A[(n >> 18 & 63) as usize] as char);
        out.push(A[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            A[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Zeroizing::new(Vec::new());
    let mut chunk = [0u32; 4];
    let mut n = 0;
    for &b in &bytes {
        if b == b'=' {
            break;
        }
        chunk[n] = val(b)?;
        n += 1;
        if n == 4 {
            let v = (chunk[0] << 18) | (chunk[1] << 12) | (chunk[2] << 6) | chunk[3];
            out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
            n = 0;
        }
    }
    match n {
        0 => {}
        2 => {
            let v = (chunk[0] << 18) | (chunk[1] << 12);
            out.push((v >> 16) as u8);
        }
        3 => {
            let v = (chunk[0] << 18) | (chunk[1] << 12) | (chunk[2] << 6);
            out.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8]);
        }
        _ => return None,
    }
    Some(std::mem::take(&mut *out))
}

#[cfg(test)]
#[path = "../tests/unit/tsig.rs"]
mod tests;
