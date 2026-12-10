//! Zone transfer exchanges (RFC 5936, RFC 1995): the request, and the checks every response
//! message passes before its records are read.

use onetdns_core::unix_now;

pub(super) const MAX_AXFR_WIRE_BYTES: usize = 64 * 1024 * 1024;

pub(super) const MAX_AXFR_RECORDS: usize = 1_000_000;

pub(super) const MAX_AXFR_MESSAGES: usize = 10_000;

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

/// Verifies the frames the nonblocking listener collected to the end.
pub(super) fn xfr_exchange_prepared(
    prepared: PreparedXfrIo,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
    mut accept: impl FnMut(&onetdns_proto::Message) -> Result<bool, String>,
) -> Result<(), String> {
    let mut transferred_bytes = 0usize;
    let mut previous_mac = prepared.request_mac;
    for (message_index, frame) in prepared.messages.into_iter().enumerate() {
        if accept_xfr_message(
            &prepared.query,
            &mut previous_mac,
            &mut transferred_bytes,
            message_index,
            &frame,
            tsig,
            &mut accept,
        )? {
            return Ok(());
        }
    }
    Err("Zone transfer response has no closing SOA".to_string())
}

/// Checks one frame's size, TSIG, and envelope, then hands it to the content consumer.
#[allow(clippy::too_many_arguments)]
fn accept_xfr_message(
    query: &onetdns_proto::Message,
    previous_mac: &mut Option<Vec<u8>>,
    transferred_bytes: &mut usize,
    message_index: usize,
    frame: &XfrFrame,
    tsig: Option<&onetdns_dnssec::tsig::TsigKey>,
    accept: &mut impl FnMut(&onetdns_proto::Message) -> Result<bool, String>,
) -> Result<bool, String> {
    let buffer = &*frame.wire;
    if message_index >= MAX_AXFR_MESSAGES {
        return Err("Zone transfer response has no closing SOA".to_string());
    }
    *transferred_bytes = transferred_bytes
        .checked_add(2 + buffer.len())
        .ok_or_else(|| "AXFR transfer size calculation overflowed".to_string())?;
    if *transferred_bytes > MAX_AXFR_WIRE_BYTES {
        return Err("AXFR response exceeds the total size limit".to_string());
    }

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
                ));
            }
        }
    } else {
        buffer
    };
    let message = onetdns_proto::Message::parse(effective)
        .map_err(|_| "Could not parse the zone transfer response".to_string())?;
    let question_ok = if message_index == 0 {
        message.questions.len() == 1
            && message.questions[0]
                .name
                .eq_ignore_case(&query.questions[0].name)
            && message.questions[0].qtype == query.questions[0].qtype
            && message.questions[0].qclass == query.questions[0].qclass
    } else {
        message.questions.is_empty()
    };
    if message.header.rcode != 0 {
        return Err(xfr_rcode_error(message.header.rcode));
    }
    if !message.header.response
        || message.header.id != query.header.id
        || message.header.opcode != 0
        || !message.header.authoritative
        || message.header.truncated
        || !question_ok
        || !message.authorities.is_empty()
    {
        return Err(
            "Zone transfer response header or question does not match the request".to_string(),
        );
    }
    accept(&message)
}

fn xfr_rcode_error(rcode: u16) -> String {
    format!("Zone transfer response code: {rcode}")
}

/// Must check the same text `xfr_rcode_error` builds; if the two drift apart, the fallback to a
/// full transfer silently stops.
pub(super) fn xfr_error_is_notimp(error: &str) -> bool {
    error == xfr_rcode_error(onetdns_proto::ResponseCode::NotImp.0)
}

pub(super) fn xfr_rr_equal(left: &onetdns_proto::Record, right: &onetdns_proto::Record) -> bool {
    left.name.eq_ignore_case(&right.name)
        && left.rtype == right.rtype
        && left.class == right.class
        && onetdns_dnssec::canonical_rdata(&left.rdata)
            == onetdns_dnssec::canonical_rdata(&right.rdata)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// If they drift apart, the full transfer fallback stops.
    fn ixfr_notimp_error_text_matches_the_axfr_fallback_predicate() {
        assert!(xfr_error_is_notimp(&xfr_rcode_error(
            onetdns_proto::ResponseCode::NotImp.0
        )));
        assert!(!xfr_error_is_notimp(&xfr_rcode_error(
            onetdns_proto::ResponseCode::Refused.0
        )));
    }

    /// Frames wait for the closing SOA before they are verified; an hour-long transfer must not
    /// fail its first frame's time check.
    #[test]
    fn a_frame_is_judged_by_when_it_arrived() {
        use onetdns_dnssec::tsig;
        let key = tsig::TsigKey::new(
            onetdns_proto::Name::from_str("xfr-key").unwrap(),
            vec![7; 32],
        )
        .unwrap();
        let origin = onetdns_proto::Name::from_str("frame.test").unwrap();
        let query = crate::zones::secondary::axfr::build_axfr_query(&origin);
        let request = encode_xfr_request(query, Some(&key)).unwrap();
        let request_mac = request.request_mac.unwrap();
        let signed = unix_now() - 3600;
        let mut response = request.query.clone();
        response.additionals.clear();
        response.header.response = true;
        response.header.authoritative = true;
        tsig::sign_message(&mut response, &key, signed, Some(&request_mac)).unwrap();
        let exchange = |received| {
            let prepared = PreparedXfrIo {
                query: request.query.clone(),
                request_mac: Some(request_mac.clone()),
                messages: vec![XfrFrame {
                    wire: response.try_encode().unwrap().into_boxed_slice(),
                    received,
                }],
            };
            xfr_exchange_prepared(prepared, Some(&key), |_| Ok(true))
        };
        assert_eq!(exchange(signed + 1), Ok(()));
        let late = exchange(signed + 400).unwrap_err();
        assert!(
            late.ends_with("400 seconds behind ours"),
            "늦게 도착한 프레임은 도착 시각으로 거절합니다: {late}"
        );
    }
}
