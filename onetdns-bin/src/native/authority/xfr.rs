use std::iter::once;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use onetdns_authority::Zone;
use onetdns_control::Action;
use onetdns_core::log::sampled;
use onetdns_core::{unix_now, MutexExt};
use onetdns_dnssec::tsig;
use onetdns_filter::FilterClient;
use onetdns_proto::walk::{self, WireRecord};
use onetdns_proto::{
    DnsClass, Edns, Message, Name as ApName, ProtoError, RData as ApRData, Record as ApRecord,
    RecordType as ApRt, ResponseCode, Writer,
};
use onetdns_runtime::{RequestCtx, Transport as RtTransport};

use super::tsig::TsigContext;
use crate::native::observe::QueryLog;
use crate::native::response::{base_response, error_resp, finalize};
use crate::native::NativeServer;
use crate::zones::serial_gt;

impl NativeServer {
    pub(crate) fn open_transfer(
        &self,
        log: &QueryLog,
        request: &Message,
        ctx: &RequestCtx,
        client: &FilterClient,
        edns: Option<Edns>,
    ) -> Result<Transfer, Message> {
        let authority = self.authority.load();
        let features = self.features.load();
        let recursion_available = features.recursion_available(request.header.opcode);
        let question = &request.questions[0];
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
        let store = self.xfr_store.as_ref().map(|store| store.load());
        let zone = store.as_ref().and_then(|store| store.zone_exact(qname));
        let Some(zone) = zone else {
            static UNKNOWN_ZONE: AtomicU64 = AtomicU64::new(0);
            if let Some(count) = sampled(&UNKNOWN_ZONE) {
                onetdns_core::warn!(event = "xfr.unknown_zone", peer = %ctx.src.ip(), zone = %qname.to_ascii_lower(), count = count, "Refused transfer of a zone this server is not authoritative for");
            }
            return Err(reply.whole(request, ResponseCode(9), None, false));
        };

        let streams = ctx.transport.supports_xfr();
        let mut changes = None;
        if qtype == ApRt(251) {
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
            let ledger = self.ledger.lock_recover();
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
fn ixfr_client_serial(request: &Message, qname: &ApName) -> Option<u32> {
    match request.authorities.as_slice() {
        [record]
            if record.name.eq_ignore_case(qname)
                && record.rtype == ApRt::SOA
                && record.class == DnsClass::IN =>
        {
            match &record.rdata {
                ApRData::Soa(soa) => Some(soa.serial),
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
        answer: Option<ApRecord>,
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
        let question = &request.questions[0];
        let mut header = base_response(request).header;
        header.authoritative = true;
        header.recursion_available = self.reply.recursion_available;
        let mut opt = Writer::new();
        if let Some(edns) = &self.reply.edns {
            edns.try_to_record()
                .expect("Response EDNS limited internally can always be encoded")
                .encode(&mut opt);
        }
        let mut opt = opt.buf;
        let signature = match self.reply.tsig {
            Some(_) => tsig::MAX_REQUEST_TSIG_LEN,
            None => 0,
        };
        let mut records = records.peekable();
        let mut mac = None;
        let mut first = true;
        while first || records.peek().is_some() {
            out.clear();
            // RFC 5936: only the first message repeats the question and answers the request's OPT.
            if std::mem::take(&mut first) {
                let name = question.name.as_uncompressed_wire();
                out.begin_reply(header.id, name, question.qtype.0, question.qclass.0);
            } else {
                out.begin_message(header.id);
            }
            let opt = std::mem::take(&mut opt);
            let end = out.limit() - signature - opt.len();
            let mut count = 0;
            while let Some(record) =
                records.next_if(|record| count == 0 || out.buf.len() + record.wire_bytes() <= end)
            {
                record.encode(out);
                count += 1;
            }
            out.push_bytes(&opt);
            out.end_reply(header.flags(), [count, 0, u16::from(!opt.is_empty())]);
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

fn note_too_long(zone: &ApName, error: &ProtoError) {
    static TOO_LONG: AtomicU64 = AtomicU64::new(0);
    if let Some(count) = sampled(&TOO_LONG) {
        onetdns_core::warn!(event = "xfr.record_too_long", zone = %zone.to_ascii_lower(), %error, count = count, "Ended a zone transfer at a record that does not fit in a message");
    }
}
