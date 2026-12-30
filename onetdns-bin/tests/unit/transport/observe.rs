use super::*;
use crate::transport::testing::error_count;

#[test]
fn records_stage_counter() {
    let before = error_count("test", "parse");
    record_error("test", "parse", None, "synthetic failure");
    assert_eq!(error_count("test", "parse"), before.saturating_add(1));
}

#[test]
fn counts_from_many_threads_add_up() {
    let threads: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(|| {
                for _ in 0..1_000 {
                    record_error("test_threads", "stage", None, "synthetic failure");
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(
        error_count("test_threads", "stage"),
        8_000,
        "스레드별로 나눈 카운트를 합치면 기록한 횟수와 같아야 합니다"
    );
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
