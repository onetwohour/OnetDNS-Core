use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use onetdns_authority::{WireEdns, WireRequest, Zone};
use onetdns_control::{flag, Action, Answers, EventDiag, QueryName, Rcode};
use onetdns_core::{
    AclDecision, BlockResponse, FilterExplanation, FilterVerdict, RateDecision, RateLimiter,
    Snapshot,
};
use onetdns_filter::safesearch::safe_target;
use onetdns_filter::{BlockEngine, FilterClient, NameKey};
use onetdns_proto::suffix_map::SuffixSet;
use onetdns_proto::walk::record_at;
use onetdns_proto::wire::HEADER_LEN;
use onetdns_proto::{DnsClass, Labels, RecordType as ApRt, ResponseCode, Writer, EDE_OPTION};
use onetdns_runtime::{answer_limit, Now, RequestCtx, Transport};

use crate::cache::wire::{opt_head, scan_query, ScannedQuery};
use crate::native::observe::{
    resolved_action, scanned_query_flags, tap, wire_rcode, wire_response_flags, wire_size, QueryLog,
};
use crate::native::query::RuleMatch;
use crate::native::response::{block_rcode, Reason, BLOCKED, OVER_RATE};
use crate::native::{NativeFeatures, NativeServer, MAX_LARGE_QUERY_BYTES};
use crate::resolver::chain::Chain;
use crate::resolver::layers::LeaseNameScope;

/// How far the wire path took a query it leaves to the pipeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Checked {
    Nothing,
    Rate,
    Filter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LaneGates {
    pub(crate) wire: bool,
    pub(crate) cache: bool,
    pub(crate) authority: bool,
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
pub(crate) struct Gates {
    pub(crate) lanes: LaneGates,
    pub(crate) lease_names: Option<LeaseNameScope>,
    pub(crate) ipset_names: Option<Arc<SuffixSet>>,
    /// Bumped by every setting that changes responses, so older entries do not go out.
    pub(crate) epoch: u32,
}

impl Gates {
    /// A stored answer would hide a later lease, or skip filling an ipset.
    fn chain_only(&self, qname: &[u8], qtype: u16) -> bool {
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
    name: Labels<'a>,
    qtype: ApRt,
    client: FilterClient<'a, 'c>,
    ctx: &'a RequestCtx<'c>,
    room: usize,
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
        let open = features.wire.lanes.wire && !whole;
        let scanned = open.then(|| scan_query(packet)).flatten();
        let asking = scanned.as_ref();
        let asking = asking.and_then(|scanned| self.asking(under, scanned, ctx, out));
        let Some(asking) = asking else {
            return Err(Checked::Nothing);
        };

        let client = &asking.client;
        if features.admission.limiters.check(client) == RateDecision::Throttle {
            return self.throttle_on_wire(&asking, now.instant, out);
        }
        let mut text = NameKey::default();
        let explained = client.verdict_with_rule(asking.name, asking.qtype, &mut text);
        match &explained.verdict {
            FilterVerdict::Allow => {}
            FilterVerdict::Block(with) => {
                return self.block_on_wire(&asking, &explained, with, now.instant, out)
            }
            FilterVerdict::Rewrite(_) | FilterVerdict::Drop => return Err(Checked::Rate),
        }
        let checked = match explained.hits {
            None => Checked::Filter,
            Some(_) => Checked::Rate,
        };
        if self.safe_search_for(client) && safe_target(asking.name).is_some() {
            return Err(checked);
        }

        let key = asking.scanned.canonical_qname();
        let route = self.client_upstreams.find(client);
        let chain = route.unwrap_or(&features.chain);
        if chain.precedes_zones(key, asking.qtype) {
            return Err(checked);
        }
        let zones = chain.zones();
        let zone = zones.as_deref();
        let zone = zone.and_then(|zones| zones.zone_answering_key(key, asking.qtype));
        match zone {
            Some(zone) if asking.zone_answers(zone, chain, out) => {}
            None if asking.cache_answers(chain, now, out) => {}
            _ => return Err(checked),
        }
        explained.count_hit();
        self.record_answer(&asking, zone.is_none(), now.instant, &out.buf);
        Ok(())
    }

    fn asking<'a, 'c>(
        &self,
        under: &'a Conditions,
        scanned: &'a ScannedQuery<'a>,
        ctx: &'a RequestCtx<'c>,
        out: &Writer,
    ) -> Option<Asking<'a, 'c>> {
        if under.features.changes(scanned, ctx) {
            return None;
        }
        let client = self.identify(ctx, None);
        if under.features.admission.acl.check(&client) != AclDecision::Allow {
            return None;
        }
        let qtype = ApRt(scanned.qtype);
        let view = self.view_address(&client, scanned.canonical_qname(), qtype);
        if view.is_some() {
            return None;
        }
        let udp_size = scanned.edns.map(|edns| edns.udp_payload);
        Some(Asking {
            under,
            scanned,
            name: Labels::from_uncompressed_wire(scanned.qname())?,
            qtype,
            client: under.filter.client(client),
            ctx,
            room: answer_limit(ctx.transport, udp_size, out),
        })
    }

    pub(super) fn safe_search_for(&self, client: &FilterClient<'_, '_>) -> bool {
        client
            .safe_search()
            .unwrap_or_else(|| self.safe_search.load(Ordering::Relaxed))
    }

    fn throttle_on_wire(
        &self,
        asking: &Asking<'_, '_>,
        received: Instant,
        out: &mut Writer,
    ) -> Result<(), Checked> {
        asking.write_head(ResponseCode::ServFail, false, false, out);
        if !asking.write_reason(OVER_RATE, out) {
            return Err(Checked::Nothing);
        }
        self.record_refusal(asking, Action::Throttled, "", received, &out.buf);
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
        if !asking.write_reason(BLOCKED, out) {
            return Err(Checked::Rate);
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
        let name = QueryName::Wire(asking.scanned.qname());
        log.rec_rule(&asking.client, action, name, Some(asking.qtype), rule);
        log.sent(wire);
        tap(&asking.under.features, asking.ctx, received, wire);
    }

    fn record_answer(&self, asking: &Asking<'_, '_>, cached: bool, received: Instant, wire: &[u8]) {
        let log = QueryLog::new(self.events(), received);
        if log.is_on() {
            let scanned = asking.scanned;
            let mut flags = scanned_query_flags(scanned) | wire_response_flags(wire);
            if cached {
                log.cache_lookup(true);
                flags |= flag::CACHE_HIT;
            }
            let rcode = wire_rcode(wire);
            log.rec_diag(
                &asking.client,
                resolved_action(rcode),
                QueryName::Wire(scanned.qname()),
                Some(asking.qtype),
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
    fn zone_answers(&self, zone: &Zone, chain: &Chain, out: &mut Writer) -> bool {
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
            name: scanned.qname(),
            key: scanned.canonical_qname(),
            qtype: self.qtype,
            edns: scanned.edns.map(|edns| WireEdns {
                udp_payload: features.edns_buffer.0,
                dnssec_ok: edns.dnssec_ok,
            }),
            minimal: chain.minimal_responses,
        };
        let longest = out.limit();
        out.limit_to(self.room);
        let written = zone.write_answer(&request, out);
        out.limit_to(longest);
        // The filter also judges the names behind an alias.
        if written && !filter.is_trivially_allow() && starts_with_alias(&out.buf, scanned) {
            out.clear();
            return false;
        }
        written
    }

    fn cache_answers(&self, chain: &Chain, now: Now, out: &mut Writer) -> bool {
        let (features, scanned) = (&self.under.features, self.scanned);
        if !features.wire.lanes.cache
            || self.under.filter.has_client_specific_rules()
            || features.wire.chain_only(scanned.qname(), scanned.qtype)
        {
            return false;
        }
        let Some(cache) = chain.cache() else {
            return false;
        };
        let key = cache.hashed(scanned.key());
        let Some(hit) = cache
            .wire_get(key, self.under.tag(), now.uptime)
            .filter(|hit| hit.wire_len(scanned.edns.as_ref()) <= self.room)
        else {
            return false;
        };
        let recursion = features.recursion_available(0);
        hit.write(scanned, recursion, features.edns_buffer.0, out);
        true
    }

    fn write_head(&self, rcode: ResponseCode, answer: bool, negative: bool, out: &mut Writer) {
        let scanned = self.scanned;
        let recursion_available = self.under.features.recursion_available(0);
        let flags = [
            0x80 | u8::from(scanned.rd),
            u8::from(recursion_available) << 7 | rcode.0 as u8,
        ];
        let count = |present| [0, u8::from(present)];
        let header = [
            scanned.id,
            flags,
            count(true),
            count(answer),
            count(negative),
            count(scanned.edns.is_some()),
        ];
        out.clear();
        out.buf.extend_from_slice(header.as_flattened());
        out.buf.extend_from_slice(scanned.question);
    }

    fn write_reason(&self, (code, text): Reason, out: &mut Writer) -> bool {
        if let Some(edns) = &self.scanned.edns {
            let option = [EDE_OPTION, 2 + text.len() as u16, code].map(u16::to_be_bytes);
            let option = option.as_flattened();
            let payload = self.under.features.edns_buffer.0;
            let head = opt_head(payload, edns.dnssec_ok, option.len() + text.len());
            out.buf.extend_from_slice(&head);
            out.buf.extend_from_slice(option);
            out.buf.extend_from_slice(text.as_bytes());
        }
        let fits = out.buf.len() <= self.room;
        if !fits {
            out.clear();
        }
        fits
    }

    fn write_block(&self, with: &BlockResponse, block_ttl: u32, out: &mut Writer) {
        let address: Option<IpAddr> = match (with, self.qtype) {
            (BlockResponse::ZeroIp, ApRt::A) => Some(Ipv4Addr::UNSPECIFIED.into()),
            (BlockResponse::ZeroIp, ApRt::AAAA) => Some(Ipv6Addr::UNSPECIFIED.into()),
            (BlockResponse::Custom { v4: Some(v4), .. }, ApRt::A) => Some((*v4).into()),
            (BlockResponse::Custom { v6: Some(v6), .. }, ApRt::AAAA) => Some((*v6).into()),
            _ => None,
        };
        let negative = match with {
            BlockResponse::NxDomain | BlockResponse::NoData => true,
            BlockResponse::Custom { .. } => address.is_none(),
            BlockResponse::Refused | BlockResponse::ZeroIp => false,
        };
        let rcode = block_rcode(with, self.qtype);
        self.write_head(rcode, address.is_some(), negative, out);
        let buf = &mut out.buf;

        let ttl = block_ttl.to_be_bytes();
        let record_head = |rtype: ApRt, rdlen: usize| {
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
                buf.extend_from_slice(record_head(ApRt::A, 4).as_flattened());
                buf.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                buf.extend_from_slice(record_head(ApRt::AAAA, 16).as_flattened());
                buf.extend_from_slice(&v6.octets());
            }
            None => {}
        }
        if negative {
            const NAMES: &[u8; 28] = b"\x07blocked\x07invalid\x00\x0ahostmaster";
            let numbers = [1u32.to_be_bytes(), ttl, ttl, ttl, ttl];
            let numbers = numbers.as_flattened();
            let head = record_head(ApRt::SOA, NAMES.len() + 2 + numbers.len());
            buf.extend_from_slice(head.as_flattened());
            let mname = 0xc000 | buf.len() as u16;
            buf.extend_from_slice(NAMES);
            buf.extend_from_slice(&mname.to_be_bytes());
            buf.extend_from_slice(numbers);
        }
    }
}

impl NativeFeatures {
    fn changes(&self, scanned: &ScannedQuery<'_>, ctx: &RequestCtx<'_>) -> bool {
        let padded = self.padding_block != 0 && scanned.edns.is_some_and(|edns| edns.has_options);
        let without_cookie = self.cookies.strict && ctx.transport == Transport::Do53Udp;
        let ipv6 = self.block_aaaa || self.dns64_prefix.is_some();
        padded || without_cookie || ipv6 && scanned.qtype == ApRt::AAAA.0
    }
}

fn starts_with_alias(wire: &[u8], scanned: &ScannedQuery<'_>) -> bool {
    let answered = wire.get(6..8).is_some_and(|count| count != [0, 0]);
    let answers = HEADER_LEN + scanned.question.len();
    answered
        && record_at(wire, answers)
            .is_some_and(|(first, _)| matches!(first.rtype, ApRt::CNAME | ApRt::DNAME))
}

#[cfg(test)]
#[path = "../../tests/unit/native/wire.rs"]
mod tests;
