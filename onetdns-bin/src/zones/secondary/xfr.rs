//! Zone transfer exchanges (RFC 5936, RFC 1995): the request, and the checks every response
//! message passes before its records are read.

use onetdns_core::unix_now;

/// Kept to verify the response's TSIG.
pub(super) struct EncodedXfrRequest {
    pub(super) query: onetdns_proto::Message,
    pub(super) framed_wire: Box<[u8]>,
    pub(super) request_mac: Option<Vec<u8>>,
}

/// Request sent and every frame received through the closing SOA.
pub(super) struct PreparedXfrIo {
    pub(super) query: onetdns_proto::Message,
    pub(super) request_mac: Option<Vec<u8>>,
    pub(super) messages: Vec<XfrFrame>,
}

/// One response message and the wall-clock second it arrived. Frames are verified only after the
/// closing SOA, so a TSIG time read then would fail every transfer longer than the fudge.
pub(super) struct XfrFrame {
    pub(super) wire: Box<[u8]>,
    pub(super) received: u64,
}

pub(super) fn encode_xfr_request(
    mut query: onetdns_proto::Message,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
) -> Result<EncodedXfrRequest, String> {
    let request_mac = tsig
        .map(|key| onetdns_dnssec::tsig::sign_message(&mut query, key, unix_now(), None))
        .transpose()
        .map_err(|error| format!("Could not sign the XFR query: {error}"))?;
    let wire = query
        .try_encode()
        .map_err(|error| format!("Could not encode the XFR query: {error}"))?;
    let length = u16::try_from(wire.len())
        .map_err(|_| "XFR query exceeds the DNS/TCP frame size".to_string())?;
    let mut framed_wire = Vec::with_capacity(wire.len() + 2);
    framed_wire.extend_from_slice(&length.to_be_bytes());
    framed_wire.extend_from_slice(&wire);
    Ok(EncodedXfrRequest {
        query,
        framed_wire: framed_wire.into_boxed_slice(),
        request_mac,
    })
}

/// Why a transfer gave no zone.
#[derive(Debug, PartialEq)]
pub(super) enum XfrError {
    /// The primary answered with this response code.
    Rcode(u16),
    /// The changes do not fit the zone held.
    Diverged,
    Invalid(String),
}

impl From<String> for XfrError {
    fn from(error: String) -> Self {
        Self::Invalid(error)
    }
}

impl From<&str> for XfrError {
    fn from(error: &str) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<XfrError> for String {
    fn from(error: XfrError) -> Self {
        match error {
            XfrError::Rcode(rcode) => format!("Zone transfer response code: {rcode}"),
            XfrError::Diverged => "IXFR asks to delete an RR that does not exist".to_string(),
            XfrError::Invalid(error) => error,
        }
    }
}

/// Verifies the frames the nonblocking listener collected to the end.
pub(super) fn xfr_exchange_prepared(
    prepared: PreparedXfrIo,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
    mut accept: impl FnMut(&onetdns_proto::Message) -> Result<bool, String>,
) -> Result<(), XfrError> {
    let mut previous_mac = prepared.request_mac;
    for (message_index, frame) in prepared.messages.into_iter().enumerate() {
        if accept_xfr_message(
            &prepared.query,
            &mut previous_mac,
            message_index,
            &frame,
            tsig,
            &mut accept,
        )? {
            return Ok(());
        }
    }
    Err("Zone transfer response has no closing SOA".into())
}

/// Checks one frame's TSIG and envelope, then hands it to the content consumer. The receiver has
/// already bounded the frames.
fn accept_xfr_message(
    query: &onetdns_proto::Message,
    previous_mac: &mut Option<Vec<u8>>,
    message_index: usize,
    frame: &XfrFrame,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
    accept: &mut impl FnMut(&onetdns_proto::Message) -> Result<bool, String>,
) -> Result<bool, XfrError> {
    let buffer = &*frame.wire;
    let stripped_wire;
    let effective = if let Some(key) = tsig {
        let verified = if message_index == 0 {
            onetdns_dnssec::tsig::verify_wire(buffer, key, frame.received, previous_mac.as_deref())
        } else {
            onetdns_dnssec::tsig::verify_wire_subsequent(
                buffer,
                key,
                frame.received,
                previous_mac.as_deref().unwrap_or(&[]),
            )
        };
        match verified {
            Ok((wire, mac)) => {
                *previous_mac = Some(mac);
                stripped_wire = wire;
                stripped_wire.as_slice()
            }
            Err(error) => {
                return Err(format!(
                    "TSIG verification of the zone transfer response failed: {error}"
                )
                .into());
            }
        }
    } else {
        buffer
    };
    let message = onetdns_proto::Message::parse(effective)
        .map_err(|_| "Could not parse the zone transfer response".to_string())?;
    // RFC 5936: a later message repeats the question or leaves it out.
    let question_ok = match message.questions.as_slice() {
        [] => message_index > 0,
        [question] => {
            question.name.eq_ignore_case(&query.questions[0].name)
                && question.qtype == query.questions[0].qtype
                && question.qclass == query.questions[0].qclass
        }
        _ => false,
    };
    if message.header.rcode != 0 {
        return Err(XfrError::Rcode(message.header.rcode));
    }
    if !message.header.response
        || message.header.id != query.header.id
        || message.header.opcode != 0
        || !message.header.authoritative
        || message.header.truncated
        || !question_ok
        || !message.authorities.is_empty()
    {
        return Err("Zone transfer response header or question does not match the request".into());
    }
    Ok(accept(&message)?)
}

pub(super) fn xfr_rr_equal(left: &onetdns_proto::Record, right: &onetdns_proto::Record) -> bool {
    left.canonical_key() == right.canonical_key()
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/xfr.rs"]
mod tests;
