use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use onetdns_authority::{WireRequest, Zone};
use onetdns_control::{flag, Action, Answers, EventDiag, QueryName, Rcode};
use onetdns_core::{AclDecision, BlockResponse, FilterExplanation, FilterVerdict, Snapshot};
use onetdns_filter::safesearch::safe_target;
use onetdns_filter::{BlockEngine, FilterClient, NameKey};
use onetdns_proto::suffix_map::SuffixSet;
use onetdns_proto::walk::record_at;
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{DnsClass, OptWriter, RecordType, ResponseCode, Writer};
use onetdns_resolver::cache::wire::{scan_query, KeyBuffer, ScannedQuery};
use onetdns_resolver::cache::MAX_LARGE_QUERY_BYTES;
use onetdns_resolver::chain::Chain;
use onetdns_resolver::layers::LeaseNameScope;
use onetdns_runtime::{answer_limit, Now, RequestCtx};

use crate::edns::{padding_block, ClientOptions, Refusal, BLOCKED, OVER_RATE};
use crate::observe::{
    resolved_action, scanned_query_flags, tap, wire_rcode, wire_response_flags, wire_size,
    QueryLog, RuleMatch,
};
use crate::response::block_rcode;
use crate::{NativeFeatures, NativeServer};

/// How far the wire path took a query it leaves to the pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Checked {
    Nothing,
    Admission,
    Filter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneGates {
    pub wire: bool,
    pub cache: bool,
    pub authority: bool,
}

impl Default for LaneGates {
    fn default() -> Self {
        LaneGates {
            wire: true,
            cache: true,
            authority: true,
        }
    }
}

#[derive(Clone, Default)]
pub struct Gates {
    pub lanes: LaneGates,
    pub(crate) lease_names: Option<LeaseNameScope>,
    pub(crate) ipset_names: Option<Arc<SuffixSet>>,
    /// Bumped by every setting that changes responses, so older entries do not go out.
    pub(crate) epoch: u32,
}

impl Gates {
    /// A stored answer would hide a later lease, or skip filling an ipset.
    fn chain_only(&self, qname: &[u8], qtype: RecordType) -> bool {
        self.lease_names
            .as_ref()
            .is_some_and(|scope| scope.takes(qname, qtype))
            || self
                .ipset_names
                .as_ref()
                .is_some_and(|names| names.covers(qname))
    }
}

#[derive(Clone)]
pub(super) struct Conditions {
    pub(super) features: Snapshot<NativeFeatures>,
    pub(super) filter: Snapshot<BlockEngine>,
}

impl Conditions {
    pub(super) fn tag(&self) -> u64 {
        (self.filter.id() << 32) | u64::from(self.features.wire.epoch)
    }
}

struct Asking<'a, 'c> {
    under: &'a Conditions,
    scanned: &'a ScannedQuery<'a>,
    options: ClientOptions<'a>,
    client: FilterClient<'a, 'c>,
    ctx: &'a RequestCtx<'c>,
}

impl NativeServer {
    pub(super) fn conditions(&self) -> Conditions {
        Conditions {
            features: self.features.load(),
            filter: self.filter.load(),
        }
    }

    pub(super) fn answer_wire(
        &self,
        under: &Conditions,
        packet: &[u8],
        ctx: &RequestCtx<'_>,
        now: Now,
        out: &mut Writer,
    ) -> Result<(), Checked> {
        let features = &*under.features;
        let whole = features.harden_large_queries && packet.len() > MAX_LARGE_QUERY_BYTES;
        if whole || !features.wire.lanes.wire {
            return Err(Checked::Nothing);
        }
        let mut buffer = KeyBuffer::default();
        let Some(scanned) = scan_query(packet, &mut buffer) else {
            return Err(Checked::Nothing);
        };
        let (key, qtype) = (scanned.canonical_name(), scanned.qtype);
        if features.changes(qtype) {
            return Err(Checked::Nothing);
        }
        let options = ClientOptions::read(scanned.options());
        let client = self.identify(ctx, options.mac);
        if features.admission.acl.check(&client) != AclDecision::Allow
            || self.view_address(&client, key, qtype).is_some()
        {
            return Err(Checked::Nothing);
        }
        let mut asking = Asking {
            under,
            scanned: &scanned,
            options,
            client: under.filter.client(client),
            ctx,
        };
        let longest = out.limit();
        let udp_size = scanned.edns.map(|edns| edns.udp_payload);
        out.limit_to(answer_limit(ctx.transport, udp_size, out));
        let refusal = asking.options.refusal(features, &asking.client);
        let answered = match refusal {
            Some(refusal) => self.refuse_on_wire(&asking, refusal, now.instant, out),
            None => self.answer_admitted(&asking, now, out),
        };
        out.limit_to(longest);
        if answered.is_err() {
            out.clear();
        }
        answered
    }

    fn answer_admitted(
        &self,
        asking: &Asking<'_, '_>,
        now: Now,
        out: &mut Writer,
    ) -> Result<(), Checked> {
        let (client, features) = (&asking.client, &*asking.under.features);
        let (name, qtype) = (asking.scanned.name, asking.scanned.qtype);
        let mut text = NameKey::default();
        let explained = client.verdict_with_rule(name, qtype, &mut text);
        match &explained.verdict {
            FilterVerdict::Allow => {}
            FilterVerdict::Block(with) => {
                return self.block_on_wire(asking, &explained, with, now.instant, out)
            }
            FilterVerdict::Rewrite(_) | FilterVerdict::Drop => return Err(Checked::Admission),
        }
        let checked = match explained.hits {
            None => Checked::Filter,
            Some(_) => Checked::Admission,
        };
        if self.safe_search_for(client) && safe_target(name).is_some() {
            return Err(checked);
        }

        let key = asking.scanned.canonical_name();
        let chain = features.chains.of(client);
        if chain.precedes_zones(key, qtype) {
            return Err(checked);
        }
        let zones = chain.zones();
        let zone = zones.as_deref();
        let zone = zone.and_then(|zones| zones.zone_answering_key(key, qtype));
        match zone {
            Some(zone) if asking.zone_answers(zone, out) => {}
            None if asking.cache_answers(chain, now, out) => {}
            _ => return Err(checked),
        }
        explained.count_hit();
        self.record_answer(asking, zone.is_none(), now.instant, &out.buf);
        Ok(())
    }

    pub(super) fn safe_search_for(&self, client: &FilterClient<'_, '_>) -> bool {
        client
            .safe_search()
            .unwrap_or_else(|| self.safe_search.load(Ordering::Relaxed))
    }

    fn refuse_on_wire(
        &self,
        asking: &Asking<'_, '_>,
        refusal: Refusal,
        received: Instant,
        out: &mut Writer,
    ) -> Result<(), Checked> {
        let (rcode, over_rate) = (refusal.rcode(), refusal == Refusal::OverRate);
        asking.write_head(rcode, false, false, out);
        out.buf[2] |= u8::from(refusal == Refusal::NoCookie) << 1;
        let fits = asking.fits_with_opt(out, |opt| {
            opt.set_extended_rcode(rcode.0);
            if over_rate {
                opt.push_ede(OVER_RATE.0, OVER_RATE.1);
            }
        });
        if !fits {
            return Err(Checked::Nothing);
        }
        if over_rate {
            self.record_refusal(asking, Action::Throttled, "", received, &out.buf);
        } else {
            tap(&asking.under.features, asking.ctx, received, &out.buf);
        }
        Ok(())
    }

    fn block_on_wire(
        &self,
        asking: &Asking<'_, '_>,
        explained: &FilterExplanation<'_>,
        with: &BlockResponse,
        received: Instant,
        out: &mut Writer,
    ) -> Result<(), Checked> {
        asking.write_block(with, self.block_ttl.load(Ordering::Acquire), out);
        let (code, text) = BLOCKED;
        if !asking.fits_with_opt(out, |opt| opt.push_ede(code, text)) {
            return Err(Checked::Admission);
        }
        explained.count_hit();
        let matched = explained.matched.as_deref();
        let rule = RuleMatch::filter(explained.stage, matched, explained.source);
        self.record_refusal(asking, Action::Blocked, rule, received, &out.buf);
        Ok(())
    }

    fn record_refusal<'r>(
        &self,
        asking: &Asking<'_, '_>,
        action: Action,
        rule: impl Into<RuleMatch<'r>>,
        received: Instant,
        wire: &[u8],
    ) {
        let log = QueryLog::until_sent(self.events(), received);
        let (name, qtype) = (asking.scanned.name.wire, asking.scanned.qtype);
        log.rec_rule(
            &asking.client,
            action,
            QueryName::Wire(name),
            Some(qtype),
            rule,
        );
        log.sent(wire);
        tap(&asking.under.features, asking.ctx, received, wire);
    }

    fn record_answer(&self, asking: &Asking<'_, '_>, cached: bool, received: Instant, wire: &[u8]) {
        let log = QueryLog::new(self.events(), received);
        if log.is_on() {
            let scanned = asking.scanned;
            let mut flags = scanned_query_flags(scanned) | wire_response_flags(wire);
            if cached {
                log.trace.cache_lookup(true);
                flags |= flag::CACHE_HIT;
            }
            let rcode = wire_rcode(wire);
            log.rec_diag(
                &asking.client,
                resolved_action(rcode),
                QueryName::Wire(scanned.name.wire),
                Some(scanned.qtype),
                "",
                EventDiag {
                    rcode: Rcode::Code(rcode.0),
                    answers: Answers::Wire(wire),
                    flags,
                    response_size: wire_size(wire),
                    ..Default::default()
                },
            );
        }
        tap(&asking.under.features, asking.ctx, received, wire);
    }
}

impl Asking<'_, '_> {
    fn zone_answers(&self, zone: &Zone, out: &mut Writer) -> bool {
        let (features, filter) = (&self.under.features, &self.under.filter);
        if !features.wire.lanes.authority || filter.has_rpz_ip() {
            return false;
        }
        let scanned = self.scanned;
        let request = WireRequest {
            id: u16::from_be_bytes(scanned.id),
            flags: (u16::from(scanned.rd) << 8)
                | (u16::from(features.recursion_available(0)) << 7)
                | (u16::from(scanned.cd) << 4),
            name: scanned.name.wire,
            key: scanned.canonical_name(),
            qtype: scanned.qtype,
            signed: scanned.edns.is_some_and(|edns| edns.dnssec_ok),
            minimal: features.chains.minimal_responses,
        };
        if !zone.write_answer(&request, out) {
            return false;
        }
        // The filter also judges the names behind an alias.
        if !filter.is_trivially_allow() && starts_with_alias(&out.buf, scanned) {
            return false;
        }
        self.fits_with_opt(out, |_| {})
    }

    fn cache_answers(&self, chain: &Chain, now: Now, out: &mut Writer) -> bool {
        let (features, scanned) = (&self.under.features, self.scanned);
        if !features.wire.lanes.cache
            || self.under.filter.has_client_specific_rules()
            || features.wire.chain_only(scanned.name.wire, scanned.qtype)
        {
            return false;
        }
        let Some(cache) = chain.cache() else {
            return false;
        };
        let key = cache.hashed(scanned.key);
        let hit = cache.wire_get(key, self.under.tag(), now.uptime);
        hit.is_some_and(|hit| {
            hit.write(scanned, features.recursion_available(0), out)
                && self.fits_with_opt(out, |opt| opt.push_encoded(hit.ede()))
        })
    }

    fn write_head(&self, rcode: ResponseCode, answer: bool, negative: bool, out: &mut Writer) {
        let scanned = self.scanned;
        let recursion_available = self.under.features.recursion_available(0);
        let flags = [
            0x80 | u8::from(scanned.rd),
            u8::from(recursion_available) << 7 | rcode.0 as u8 & 0xf,
        ];
        let count = |present| [0, u8::from(present)];
        let header = [
            scanned.id,
            flags,
            count(true),
            count(answer),
            count(negative),
            count(false),
        ];
        out.clear();
        out.buf.extend_from_slice(header.as_flattened());
        out.buf.extend_from_slice(scanned.question);
    }

    fn fits_with_opt(&self, out: &mut Writer, add: impl FnOnce(&mut OptWriter<'_>)) -> bool {
        if let Some(edns) = &self.scanned.edns {
            let features = &self.under.features;
            let mut opt = out.append_opt(features.edns_buffer.0, edns.dnssec_ok);
            let push = |code, data: &[&[u8]]| opt.push(code, data);
            self.options.push_replies(features, &self.client, push);
            add(&mut opt);
            opt.finish(match self.options.padding {
                true => padding_block(features, &self.client),
                false => 0,
            });
        }
        !out.is_failed() && out.buf.len() <= out.limit()
    }

    fn write_block(&self, with: &BlockResponse, block_ttl: u32, out: &mut Writer) {
        let qtype = self.scanned.qtype;
        let address: Option<IpAddr> = match (with, qtype) {
            (BlockResponse::ZeroIp, RecordType::A) => Some(Ipv4Addr::UNSPECIFIED.into()),
            (BlockResponse::ZeroIp, RecordType::AAAA) => Some(Ipv6Addr::UNSPECIFIED.into()),
            (BlockResponse::Custom { v4: Some(v4), .. }, RecordType::A) => Some((*v4).into()),
            (BlockResponse::Custom { v6: Some(v6), .. }, RecordType::AAAA) => Some((*v6).into()),
            _ => None,
        };
        let negative = match with {
            BlockResponse::NxDomain | BlockResponse::NoData => true,
            BlockResponse::Custom { .. } => address.is_none(),
            BlockResponse::Refused | BlockResponse::ZeroIp => false,
        };
        let rcode = block_rcode(with, qtype);
        self.write_head(rcode, address.is_some(), negative, out);
        let buf = &mut out.buf;

        let ttl = block_ttl.to_be_bytes();
        let record_head = |rtype: RecordType, rdlen: usize| {
            [
                [0xc0, HEADER_LEN as u8],
                rtype.0.to_be_bytes(),
                DnsClass::IN.0.to_be_bytes(),
                [ttl[0], ttl[1]],
                [ttl[2], ttl[3]],
                (rdlen as u16).to_be_bytes(),
            ]
        };
        match address {
            Some(IpAddr::V4(v4)) => {
                buf.extend_from_slice(record_head(RecordType::A, 4).as_flattened());
                buf.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                buf.extend_from_slice(record_head(RecordType::AAAA, 16).as_flattened());
                buf.extend_from_slice(&v6.octets());
            }
            None => {}
        }
        if negative {
            const NAMES: &[u8; 28] = b"\x07blocked\x07invalid\x00\x0ahostmaster";
            let numbers = [1u32.to_be_bytes(), ttl, ttl, ttl, ttl];
            let numbers = numbers.as_flattened();
            let head = record_head(RecordType::SOA, NAMES.len() + 2 + numbers.len());
            buf.extend_from_slice(head.as_flattened());
            let mname = 0xc000 | buf.len() as u16;
            buf.extend_from_slice(NAMES);
            buf.extend_from_slice(&mname.to_be_bytes());
            buf.extend_from_slice(numbers);
        }
    }
}

impl NativeFeatures {
    fn changes(&self, qtype: RecordType) -> bool {
        qtype == RecordType::AAAA && (self.block_aaaa || self.dns64_prefix.is_some())
    }
}

fn starts_with_alias(wire: &[u8], scanned: &ScannedQuery<'_>) -> bool {
    let answered = wire.get(6..8).is_some_and(|count| count != [0, 0]);
    let answers = HEADER_LEN + scanned.question.len();
    answered
        && record_at(wire, answers)
            .is_some_and(|(first, _)| matches!(first.rtype, RecordType::CNAME | RecordType::DNAME))
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
