use super::*;
use onetdns_core::BlockResponse;

#[test]
fn shared_filter_gate_tracks_hot_replacement() {
    use crate::build_from_str;

    let shared = SharedFilter::from_pointee(build_from_str("", "", BlockResponse::NxDomain));
    assert!(!shared.wire_blocked());

    shared.store(Arc::new(build_from_str(
        "||blocked.test^",
        "",
        BlockResponse::NxDomain,
    )));
    assert!(shared.wire_blocked());

    shared.store(Arc::new(build_from_str("", "", BlockResponse::NxDomain)));
    assert!(!shared.wire_blocked());
}
