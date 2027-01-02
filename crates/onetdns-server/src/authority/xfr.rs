use std::iter::once;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use onetdns_authority::Zone;
use onetdns_control::Action;
use onetdns_core::log::sampled;
use onetdns_core::{unix_now, MutexExt};
use onetdns_dnssec::tsig;
use onetdns_filter::FilterClient;
use onetdns_proto::rdata::WireRecord;
use onetdns_proto::{
    walk, DnsClass, Edns, Message, Name, ProtoError, RData, Record, RecordType, ResponseCode,
    Writer, EMPTY_OPT_LEN,
};
use onetdns_resolver::answer::{base_response, error_resp};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};
use onetdns_zones::serial_gt;

use super::tsig::TsigContext;
use crate::edns::finalize;
use crate::observe::QueryLog;
use crate::NativeServer;

impl NativeServer {
    pub(crate) fn open_transfer(
        &self,
        log: &QueryLog,
        request: &Message,
        ctx: &RequestCtx,
        client: &FilterClient,
        edns: Option<Edns>,
    ) -> Result<Transfer, Message> {
        let authority = self.zones.settings.load();
        let features = self.features.load();
        let recursion_available = features.recursion_available(request.header.opcode);
        let question = request.asked();
        let (qname, qtype) = (&question.name, question.qtype);
        let record = |action| log.rec(client, action, Some(qname), Some(qtype));

        if !authority.xfr_allow.contains(&ctx.src.ip()) {
            static NOT_ALLOWED: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&NOT_ALLOWED) {
                onetdns_core::warn!(event = "xfr.refused", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), reason = "not_in_xfr_allow", count = count, "Refused zone transfer from an address that is not allowed");
            }
            record(Action::Refused);
            let mut refused = finalize(error_resp(request, ResponseCode::Refused), edns);
            refused.header.recursion_available = recursion_available;
            return Err(refused);
        }

        let tsig = match self.check_tsig(request, ctx.raw, authority.xfr_tsig_required) {
            Ok(tsig) => tsig,
            Err(response) => {
                static TSIG_FAILED: AtomicU64 = AtomicU64::new(0);
                if let Some(count) = sampled(&TSIG_FAILED) {
                    onetdns_core::warn!(event = "xfr.refused", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), reason = "tsig", count = count, "Refused zone transfer because TSIG verification failed");
                }
                record(Action::Refused);
                return Err(response);
            }
        };
        let reply = Reply {
            recursion_available,
            edns,
            tsig,
        };
        let store = self.zones.store.load();
        let Some(zone) = store.zone_exact(qname) else {
            static UNKNOWN_ZONE: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&UNKNOWN_ZONE) {
                onetdns_core::warn!(event = "xfr.unknown_zone", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), count = count, "Refused transfer of a zone this server is not authoritative for");
            }
            return Err(reply.whole(request, ResponseCode(9), None, false));
        };

        let streams = ctx.transport.supports_xfr();
        let mut changes = None;
        if qtype == RecordType(251) {
            let Some(serial) = ixfr_client_serial(request, qname) else {
                return Err(reply.whole(request, ResponseCode::FormErr, None, false));
            };
            // RFC 1995: a client at or past the serial gets the SOA alone, as any does over UDP.
            let behind = serial_gt(zone.soa().serial, serial);
            if ctx.transport == RtTransport::Do53Udp || streams && !behind {
                record(Action::Resolved);
                let soa = Some(zone.soa_record());
                return Err(reply.whole(request, ResponseCode::NoError, soa, behind));
            }
            let ledger = self.zones.ledger.lock_recover();
            let journal = ledger.journals.get(&qname.canonical_key());
            changes = journal.and_then(|journal| journal.changes_since(serial, zone));
        }
        if !streams {
            record(Action::Refused);
            return Err(reply.whole(request, ResponseCode::Refused, None, false));
        }
        record(Action::Resolved);
        Ok(Transfer {
            zone: zone.clone(),
            changes,
            reply,
        })
    }
}

/// RFC 1995 puts it in the authority section.
fn ixfr_client_serial(request: &Message, qname: &Name) -> Option<u32> {
    match request.authorities.as_slice() {
        [record]
            if record.name.eq_ignore_case(qname)
                && record.rtype == RecordType::SOA
                && record.class == DnsClass::IN =>
        {
            match &record.rdata {
                RData::Soa(soa) => Some(soa.serial),
                _ => None,
            }
        }
        _ => None,
    }
}

struct Reply {
    recursion_available: bool,
    edns: Option<Edns>,
    tsig: Option<TsigContext>,
}

impl Reply {
    fn whole(
        &self,
        request: &Message,
        rcode: ResponseCode,
        answer: Option<Record>,
        truncated: bool,
    ) -> Message {
        let mut message = base_response(request);
        message.header.authoritative = true;
        message.header.recursion_available = self.recursion_available;
        message.header.rcode = rcode.0;
        message.header.truncated = truncated;
        message.answers = answer.into_iter().collect();
        let mut message = finalize(message, self.edns.clone());
        if let Some((key, request_tsig)) = &self.tsig {
            tsig::sign_response_message(&mut message, key, unix_now(), request_tsig)
                .expect("A size-limited single XFR response can be encoded before TSIG signing");
        }
        message
    }

    fn sign(&self, out: &mut Writer, last: &mut Option<Vec<u8>>) -> Result<(), ProtoError> {
        if let Some(error) = out.error() {
            return Err(error.clone());
        }
        // As each goes out: a time set at the start would be too old for the last ones.
        let now = unix_now();
        if let Some((key, request)) = &self.tsig {
            *last = Some(match last {
                None => tsig::sign_response_wire(out, key, now, request)?,
                Some(mac) => tsig::sign_response_wire_subsequent(out, key, now, mac, request)?,
            });
        }
        Ok(())
    }
}

pub(crate) struct Transfer {
    zone: Zone,
    changes: Option<Vec<Arc<[u8]>>>,
    reply: Reply,
}

impl Transfer {
    pub(crate) fn send(
        &self,
        request: &Message,
        out: &mut Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        let Some(soa) = self.zone.wire_soa() else {
            return false;
        };
        match &self.changes {
            Some(changes) => {
                let changes = changes.iter().flat_map(|records| walk::records(records));
                let records = once(soa).chain(changes).chain(once(soa));
                self.stream(records, request, out, emit)
            }
            None => self.stream(self.zone.axfr(), request, out, emit),
        }
    }

    fn stream<'r>(
        &self,
        records: impl Iterator<Item = WireRecord<'r>>,
        request: &Message,
        out: &mut Writer,
        emit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        let question = request.asked();
        let mut header = base_response(request).header;
        header.authoritative = true;
        header.recursion_available = self.reply.recursion_available;
        let longest = out.limit();
        let unsigned = match self.reply.tsig {
            Some(_) => longest - tsig::MAX_REQUEST_TSIG_LEN,
            None => longest,
        };
        let mut records = records.peekable();
        let mut mac = None;
        let mut first = true;
        while first || records.peek().is_some() {
            out.clear();
            out.limit_to(unsigned);
            // RFC 5936: only the first message repeats the question and answers the request's OPT.
            let edns = if std::mem::take(&mut first) {
                let name = question.name.as_uncompressed_wire();
                out.begin_reply(header.id, name, question.qtype.0, question.qclass.0);
                self.reply.edns.as_ref()
            } else {
                out.begin_message(header.id);
                None
            };
            let opt = |edns: &Edns| EMPTY_OPT_LEN + edns.options.as_bytes().len();
            let end = unsigned - edns.map_or(0, opt);
            let mut count = 0;
            while let Some(record) =
                records.next_if(|record| count == 0 || out.buf.len() + record.wire_bytes() <= end)
            {
                record.encode(out);
                count += 1;
            }
            if let Some(edns) = edns {
                edns.encode(edns.udp_payload, header.rcode, out);
            }
            out.end_reply(header.flags(), [count, 0, u16::from(edns.is_some())]);
            out.limit_to(longest);
            if let Err(error) = self.reply.sign(out, &mut mac) {
                note_too_long(&question.name, &error);
                return false;
            }
            if !emit(&out.buf) {
                return false;
            }
        }
        true
    }
}

fn note_too_long(zone: &Name, error: &ProtoError) {
    static TOO_LONG: AtomicU64 = AtomicU64::new(0);
    if let Some(count) = sampled(&TOO_LONG) {
        onetdns_core::warn!(event = "xfr.record_too_long", zone = %zone.to_ascii_lower(), %error, count = count, "Ended a zone transfer at a record that does not fit in a message");
    }
}
