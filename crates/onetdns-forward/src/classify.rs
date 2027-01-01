use onetdns_proto::alias::{answers_question, chain_end};
use onetdns_proto::{Message, RecordType, ResponseCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespClass {
    Final,

    Retryable,

    /// NXDOMAIN without a proving SOA, or NOERROR without records for the name.
    Incomplete,
}

pub(crate) fn response_class(resp: &Message) -> RespClass {
    let rcode = resp.header.rcode;
    if rcode == ResponseCode::NXDomain.0 {
        return if !answers_question(resp, &resp.answers) && has_negative_soa(resp) {
            RespClass::Final
        } else {
            RespClass::Incomplete
        };
    }
    if rcode == ResponseCode::YXDomain.0 {
        return RespClass::Final;
    }
    if rcode != ResponseCode::NoError.0 {
        return RespClass::Retryable;
    }
    if answers_question(resp, &resp.answers) || has_negative_soa(resp) {
        RespClass::Final
    } else {
        RespClass::Incomplete
    }
}

impl RespClass {
    /// An empty answer would be cached as a false "does not exist".
    pub(crate) fn outranks(self, kept: RespClass) -> bool {
        self == RespClass::Retryable && kept == RespClass::Incomplete
    }
}

/// An SOA from elsewhere proves nothing, or anyone could deny any name.
fn has_negative_soa(resp: &Message) -> bool {
    let Some(question) = resp.questions.first() else {
        return false;
    };
    let Some(terminal) = chain_end(resp, &resp.answers) else {
        return false;
    };
    resp.authorities.iter().any(|record| {
        record.class == question.qclass
            && record.rtype == RecordType::SOA
            && record.name.num_labels() <= terminal.num_labels()
            && terminal
                .suffix(record.name.num_labels())
                .eq_ignore_case(&record.name)
    })
}

#[cfg(test)]
#[path = "../tests/unit/classify.rs"]
mod tests;
