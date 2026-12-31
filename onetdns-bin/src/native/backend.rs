use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::{FilterVerdict, Snapshot, SnapshotCell};
use onetdns_filter::SharedFilter;
use onetdns_forward::Forwarder;
use onetdns_proto::{Message, Record as ApRecord, RecordType as ApRt};
use onetdns_recurse::{RecurseError, Recursor, Resolved};

use crate::native::net::{aside, Arrival, Cx, Net};
use crate::native::observe::AnsweredBy;
use crate::native::response::answer_ips;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveFailure {
    TransportExhausted,

    Permanent(Option<u16>),

    Busy,

    /// Nothing was asked, and the query may come again.
    Full,
}

impl ResolveFailure {
    pub(crate) fn is_remembered(self) -> bool {
        !matches!(self, Self::Busy | Self::Full)
    }
}

#[derive(Clone)]
pub enum ResolveOutcome {
    Response(Message),
    /// Only the response policy, which knows the client, may hand it out.
    NsRule(Message, FilterVerdict),
    Failure(ResolveFailure),
}

impl ResolveOutcome {
    pub(crate) fn into_answer(self) -> Result<(Message, Option<FilterVerdict>), ResolveFailure> {
        match self {
            Self::Response(answer) => Ok((answer, None)),
            Self::NsRule(answer, rule) => Ok((answer, Some(rule))),
            Self::Failure(failure) => Err(failure),
        }
    }

    pub(crate) fn answer_mut(&mut self) -> Option<(&mut Message, Option<&FilterVerdict>)> {
        match self {
            Self::Response(answer) => Some((answer, None)),
            Self::NsRule(answer, rule) => Some((answer, Some(rule))),
            Self::Failure(_) => None,
        }
    }

    pub fn map_answer(mut self, change: impl FnOnce(&mut Message)) -> Self {
        if let Some((answer, _)) = self.answer_mut() {
            change(answer);
        }
        self
    }

    /// Without a name server rule to apply, its answer must not go out.
    pub(crate) fn into_response(self) -> Option<Message> {
        match self {
            Self::Response(answer) => Some(answer),
            Self::NsRule(..) | Self::Failure(_) => None,
        }
    }
}

pub trait Resolver: Send + Sync {
    fn resolve(&self, request: &Message) -> Option<Message>;

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        match self.resolve(request) {
            Some(response) => ResolveOutcome::Response(response),
            None => ResolveOutcome::Failure(ResolveFailure::Permanent(None)),
        }
    }

    fn resolve_from(&self, request: &Message) -> (ResolveOutcome, Option<AnsweredBy>) {
        (self.resolve_outcome(request), None)
    }
}

impl Resolver for Forwarder {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.resolve_outcome(request).into_response()
    }

    fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
        Resolver::resolve_from(self, request).0
    }

    fn resolve_from(&self, request: &Message) -> (ResolveOutcome, Option<AnsweredBy>) {
        match Forwarder::resolve_from(self, request) {
            Ok((answer, upstream)) => (
                ResolveOutcome::Response(forwarded_answer(request, answer)),
                Some(AnsweredBy::upstream(self.label(upstream))),
            ),
            Err(error) => (ResolveOutcome::Failure(forward_failure(&error)), None),
        }
    }
}

#[derive(Clone)]
pub enum Base {
    Forward(Arc<Forwarder>),
    Recurse(Arc<Recursion>),
    Blocking(Arc<dyn Resolver>),
}

impl From<Arc<Forwarder>> for Base {
    fn from(forwarder: Arc<Forwarder>) -> Self {
        if forwarder.reactor_can_ask() {
            Base::Forward(forwarder)
        } else {
            Base::Blocking(forwarder)
        }
    }
}

impl From<Forwarder> for Base {
    fn from(forwarder: Forwarder) -> Self {
        Arc::new(forwarder).into()
    }
}

impl Base {
    pub(crate) fn exchanges(&self) -> usize {
        match self {
            Base::Forward(forwarder) => forwarder.batch(),
            Base::Recurse(_) | Base::Blocking(_) => 1,
        }
    }

    pub(super) fn timeout(&self) -> Duration {
        match self {
            Base::Forward(forwarder) => forwarder.timeout(),
            Base::Recurse(recursion) => recursion.recursor.timeout(),
            Base::Blocking(_) => Duration::ZERO,
        }
    }

    pub(crate) async fn resolve(&self, cx: &Cx<'_, '_>, request: &Message) -> ResolveOutcome {
        let failed = ResolveOutcome::Failure;
        if request.questions.is_empty() {
            return failed(ResolveFailure::Permanent(None));
        }
        if !cx.net.admit(Some(self)) {
            return failed(ResolveFailure::Full);
        }
        if let Base::Blocking(resolver) = self {
            let (outcome, server) = aside(|| cx.net.block(resolver, request)).await;
            if let Some(server) = server {
                cx.log.answered_by(|| server);
            }
            return outcome;
        }
        let arrived = match cx.net {
            Net::Caller => self.ask_here(request),
            Net::Lane(lane) => lane.ask(self, request).await,
        };
        match (self, arrived) {
            (Base::Forward(forwarder), Arrival::Forwarded(Ok((answer, upstream)))) => {
                cx.log
                    .answered_by(|| AnsweredBy::upstream(forwarder.label(upstream)));
                ResolveOutcome::Response(forwarded_answer(request, answer))
            }
            (Base::Recurse(recursion), Arrival::Recursed(Ok(found))) => {
                if let Some(server) = found.answered_by {
                    cx.log.answered_by(|| AnsweredBy::Server(server));
                }
                recursion.outcome(request, found)
            }
            (_, Arrival::Forwarded(Err(error))) => failed(forward_failure(&error)),
            (_, Arrival::Recursed(Err(error))) => failed(recurse_failure(&error)),
            _ => failed(ResolveFailure::Busy),
        }
    }

    #[inline(never)]
    fn ask_here(&self, request: &Message) -> Arrival {
        match self {
            Base::Forward(forwarder) => Arrival::Forwarded(forwarder.resolve_from(request)),
            Base::Recurse(recursion) => Arrival::Recursed(recursion.resolve(request)),
            Base::Blocking(_) => Arrival::Lost,
        }
    }
}

#[derive(Clone)]
pub struct ForwardSlot {
    inner: Arc<SnapshotCell<Option<Base>>>,
}

impl Default for ForwardSlot {
    fn default() -> Self {
        Self {
            inner: Arc::new(SnapshotCell::from_pointee(None)),
        }
    }
}

impl ForwardSlot {
    pub(crate) fn new(base: impl Into<Base>) -> Self {
        Self {
            inner: Arc::new(SnapshotCell::from_pointee(Some(base.into()))),
        }
    }

    pub(crate) fn load(&self) -> Snapshot<Option<Base>> {
        self.inner.load()
    }

    pub fn replace(&self, forwarder: Arc<Forwarder>) {
        self.inner.store(Arc::new(Some(forwarder.into())));
    }
}

pub static DNSSEC_BOGUS_TOTAL: AtomicU64 = AtomicU64::new(0);

pub(crate) fn note_dnssec_bogus(qname: &onetdns_proto::Name) {
    let count = DNSSEC_BOGUS_TOTAL
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    if count.is_power_of_two() {
        onetdns_core::warn!(
            event = "dnssec.validation_bogus",
            qname = %qname,
            count = count,
            "Blocked a response that failed DNSSEC validation"
        );
    }
}

fn recurse_failure(error: &onetdns_recurse::RecurseError) -> ResolveFailure {
    use onetdns_recurse::RecurseError as E;
    match error {
        E::NoResponse => ResolveFailure::TransportExhausted,
        E::NoReachableNs => {
            ResolveFailure::Permanent(Some(onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY))
        }
        E::TooManyAliases | E::TooManyQueries => {
            ResolveFailure::Permanent(Some(onetdns_proto::ede_code::OTHER))
        }
        E::Busy => ResolveFailure::Busy,
    }
}

pub(crate) fn forward_failure(error: &onetdns_forward::ForwardError) -> ResolveFailure {
    use onetdns_forward::ForwardError as E;
    match error {
        E::Timeout | E::Io(_) | E::BadResponse => ResolveFailure::TransportExhausted,
        E::NoUpstream => ResolveFailure::Permanent(None),
        E::Busy => ResolveFailure::Busy,
    }
}

pub(crate) fn failure_diagnosis(
    failure: &ResolveFailure,
) -> (&'static str, &'static str, Option<u16>) {
    match failure {
        ResolveFailure::TransportExhausted => (
            "RESOLVER_TRANSPORT_EXHAUSTED",
            "transport_exhausted",
            Some(onetdns_proto::ede_code::NETWORK_ERROR),
        ),
        ResolveFailure::Permanent(ede) => ("RESOLVER_PERMANENT_FAILURE", "permanent", *ede),
        // No extended DNS error code fits.
        ResolveFailure::Busy | ResolveFailure::Full => ("UPSTREAM_SOCKET_LIMIT", "busy", None),
    }
}

pub struct Recursion {
    pub(crate) recursor: Recursor,
    pub(crate) ns_rpz: Option<Arc<SharedFilter>>,
    pub(crate) block_ttl: Arc<AtomicU32>,
    pub(crate) local_ttl: Arc<AtomicU32>,
}

impl Recursion {
    fn resolve(&self, request: &Message) -> Result<Resolved, RecurseError> {
        let question = &request.questions[0];
        let unchecked = request.header.checking_disabled;
        self.recursor
            .resolve_query(&question.name, question.qtype, unchecked)
    }

    /// With the DNSSEC records, whether the client asked for them or not.
    pub(crate) fn outcome(&self, request: &Message, mut found: Resolved) -> ResolveOutcome {
        let answer = std::mem::take(&mut found.message);
        let mut answer = recursed_answer(request, answer);
        let rule = self.ns_rpz.as_ref().and_then(|filter| {
            filter.load().rpz_ns_verdict(
                &request.questions[0].name,
                found.servers.names(),
                found.servers.addresses(),
                answer_ips(&answer.answers),
            )
        });
        let Some(rule) = rule.filter(|rule| !matches!(rule, FilterVerdict::Allow)) else {
            return ResolveOutcome::Response(answer);
        };
        // The rule holds for the filter of this moment, so the answer lives no longer.
        let ttl = match rule {
            FilterVerdict::Rewrite(_) => &self.local_ttl,
            _ => &self.block_ttl,
        };
        crate::resolver::layers::cap_message_ttls(&mut answer, ttl.load(Ordering::Acquire));
        ResolveOutcome::NsRule(answer, rule)
    }
}

/// This server validated nothing here and is no authority, so AD and AA go.
pub(crate) fn forwarded_answer(request: &Message, mut response: Message) -> Message {
    response.header.id = request.header.id;
    response.header.authentic_data = false;
    response.header.authoritative = false;
    normalize_response_ttls(&mut response);
    response
}

pub(crate) fn recursed_answer(request: &Message, mut response: Message) -> Message {
    response.header.id = request.header.id;
    response.questions.clone_from(&request.questions);
    normalize_response_ttls(&mut response);
    response
}

/// RFC 2181. Before the response splits, as wire bytes skip the output path.
fn normalize_response_ttls(response: &mut Message) {
    onetdns_proto::normalize_ttls(&mut response.answers);
    onetdns_proto::normalize_ttls(&mut response.authorities);
    onetdns_proto::normalize_ttls(&mut response.additionals);
}

const NSEC3PARAM: ApRt = ApRt(51);

/// Without DNSKEY and DS, which clients ask for directly.
fn is_dnssec_only_type(rtype: ApRt) -> bool {
    matches!(rtype, ApRt::RRSIG | ApRt::NSEC | ApRt::NSEC3 | NSEC3PARAM)
}

/// RFC 4035: only what the client did not ask for.
pub(crate) fn strip_dnssec_unless_requested(request: &Message, response: &mut Message) {
    let carries_dnssec = |section: &[ApRecord]| {
        section
            .iter()
            .any(|record| is_dnssec_only_type(record.rtype))
    };
    if !carries_dnssec(&response.answers)
        && !carries_dnssec(&response.authorities)
        && !carries_dnssec(&response.additionals)
    {
        return;
    }
    if request.dnssec_ok() {
        return;
    }
    let keep = |record: &ApRecord| !is_dnssec_only_type(record.rtype);
    let asked = request.questions.first().map(|question| question.qtype);
    response
        .answers
        .retain(|record| keep(record) || Some(record.rtype) == asked);
    response.authorities.retain(keep);
    response.additionals.retain(keep);
}

#[cfg(test)]
#[path = "../../tests/unit/native/backend.rs"]
mod tests;
