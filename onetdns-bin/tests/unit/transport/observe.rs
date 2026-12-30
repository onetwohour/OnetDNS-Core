use super::*;
use crate::transport::testing::error_count;

#[test]
fn records_stage_counter() {
    let before = error_count("test", "parse");
    record_error("test", "parse", None, "synthetic failure");
    assert_eq!(error_count("test", "parse"), before.saturating_add(1));
}

#[test]
fn threads_share_the_counter_of_a_stage() {
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| record_error("test_threads", "stage", None, "synthetic failure"));
        }
    });
    assert_eq!(error_count("test_threads", "stage"), 8);
}

#[test]
fn snapshot_reports_recorded_counters() {
    record_error("test_snapshot", "stage", None, "synthetic failure");
    assert!(snapshot()
        .iter()
        .any(|(t, s, c)| *t == "test_snapshot" && *s == "stage" && *c >= 1));
}

#[test]
fn quic_diagnostics_use_bounded_stage_counters() {
    let stage = onetdns_quic::QuicDiagnostic::LongPacketProtection.stage();
    let before = error_count("test_quic", stage);
    record_quic_diagnostic(
        "test_quic",
        None,
        onetdns_quic::QuicDiagnostic::LongPacketProtection,
    );
    assert_eq!(error_count("test_quic", stage), before.saturating_add(1));
}
