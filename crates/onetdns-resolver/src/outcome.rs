use onetdns_core::FilterVerdict;
use onetdns_forward::ForwardError;
use onetdns_proto::{ede_code, Message, ResponseCode};
use onetdns_recurse::RecurseError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub(crate) hash: u64,
    pub(crate) id: u32,
    pub(crate) age: u32,
}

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
    Kept(Message, Ticket),
    /// Only the response policy, which knows the client, may hand it out.
    NsRule(Message, FilterVerdict),
    /// Past its time, so nothing may store it again.
    Stale(Message),
    Failure(ResolveFailure),
}

impl ResolveOutcome {
    pub fn into_answer(self) -> Result<(Message, Option<FilterVerdict>), ResolveFailure> {
        match self {
            Self::Response(answer) | Self::Kept(answer, _) | Self::Stale(answer) => {
                Ok((answer, None))
            }
            Self::NsRule(answer, rule) => Ok((answer, Some(rule))),
            Self::Failure(failure) => Err(failure),
        }
    }

    pub fn ticket(&self) -> Option<Ticket> {
        match self {
            Self::Kept(_, ticket) => Some(*ticket),
            _ => None,
        }
    }

    pub(crate) fn answer_mut(&mut self) -> Option<(&mut Message, Option<&FilterVerdict>)> {
        match self {
            Self::Response(answer) | Self::Kept(answer, _) | Self::Stale(answer) => {
                Some((answer, None))
            }
            Self::NsRule(answer, rule) => Some((answer, Some(rule))),
            Self::Failure(_) => None,
        }
    }

    /// RFC 8767: no other response code ends the answer before it.
    pub(crate) fn is_renewed(&self) -> bool {
        match self {
            Self::Response(answer) => {
                let rcode = answer.header.rcode;
                rcode == ResponseCode::NoError.0 || rcode == ResponseCode::NXDomain.0
            }
            Self::Kept(..) | Self::NsRule(..) => true,
            Self::Stale(_) | Self::Failure(_) => false,
        }
    }

    pub fn map_answer(mut self, change: impl FnOnce(&mut Message)) -> Self {
        if let Some((answer, _)) = self.answer_mut() {
            change(answer);
        }
        self
    }

    /// Without a name server rule to apply, its answer must not go out.
    pub fn into_response(self) -> Option<Message> {
        match self {
            Self::Response(answer) | Self::Kept(answer, _) | Self::Stale(answer) => Some(answer),
            Self::NsRule(..) | Self::Failure(_) => None,
        }
    }
}

impl From<RecurseError> for ResolveFailure {
    fn from(error: RecurseError) -> Self {
        use RecurseError as E;
        match error {
            E::NoResponse => Self::TransportExhausted,
            E::NoReachableNs => Self::Permanent(Some(ede_code::NO_REACHABLE_AUTHORITY)),
            E::TooManyAliases | E::TooManyQueries => Self::Permanent(Some(ede_code::OTHER)),
            E::Busy => Self::Busy,
        }
    }
}

impl From<ForwardError> for ResolveFailure {
    fn from(error: ForwardError) -> Self {
        use ForwardError as E;
        match error {
            E::Timeout | E::Io(_) | E::Tls(_) | E::Certificate(_) | E::BadResponse => {
                Self::TransportExhausted
            }
            E::NoUpstream => Self::Permanent(None),
            E::Busy => Self::Busy,
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/outcome.rs"]
mod tests;
