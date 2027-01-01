use super::*;

use onetdns_tls::TlsError;
use ResolveFailure::*;

#[test]
fn only_a_server_that_gave_no_answer_is_left_for_another() {
    for (error, failure) in [
        (RecurseError::NoResponse, TransportExhausted),
        (RecurseError::NoReachableNs, Permanent(Some(22))),
        (RecurseError::TooManyAliases, Permanent(Some(0))),
        (RecurseError::TooManyQueries, Permanent(Some(0))),
        (RecurseError::Busy, Busy),
    ] {
        assert_eq!(ResolveFailure::from(error), failure);
    }
    for (error, failure) in [
        (ForwardError::Timeout, TransportExhausted),
        (ForwardError::Io(String::new()), TransportExhausted),
        (ForwardError::Tls(TlsError::BadCert), TransportExhausted),
        (ForwardError::Certificate(String::new()), TransportExhausted),
        (ForwardError::BadResponse, TransportExhausted),
        (ForwardError::NoUpstream, Permanent(None)),
        (ForwardError::Busy, Busy),
    ] {
        assert_eq!(ResolveFailure::from(error), failure);
    }
}
