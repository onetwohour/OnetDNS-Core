use super::*;
use crate::api::testing::{test_state, written};

#[test]
fn prometheus_exposes_fault_recovery_counters() {
    let text = written(|out| metrics_text(&test_state("adm", "ro"), out));
    assert!(text.contains("onetdns_request_panics_total"));
    assert!(text.contains("onetdns_supervisor_restarts_total"));
}

#[test]
fn prometheus_appends_extra_metrics_from_controls() {
    let text = written(|out| metrics_text(&test_state("adm", "ro"), out));
    assert!(text.contains("onetdns_transport_errors_total{transport=\"doh\",stage=\"accept\"} 3"));
}

#[test]
fn prometheus_exposes_cache_and_overload_counters() {
    let text = written(|out| metrics_text(&test_state("adm", "ro"), out));
    assert!(text.contains("onetdns_cache_hits_total"));
    assert!(text.contains("onetdns_cache_lookups_total"));
    assert!(text.contains("onetdns_dropped_log_events_total"));
    assert!(text.contains("onetdns_dropped_stream_events_total"));
    assert!(text.contains("onetdns_dropped_store_events_total"));
    assert!(text.contains("onetdns_persist_failures_total"));
}

#[test]
fn prometheus_exports_every_query_disposition() {
    let text = written(|out| metrics_text(&test_state("adm", "ro"), out));
    for action in crate::metrics::Action::ALL {
        let metric = format!("onetdns_{}_total", action.name());
        assert!(
            text.contains(&metric),
            "{metric}이 /metrics에 없습니다. 처분이 빠지면 총 질의 수가 처분 합과 어긋납니다"
        );
    }
}

#[test]
fn an_average_is_written_to_the_thousandth() {
    assert_eq!(average(Some(2.0 / 3.0)).to_string(), "0.667");
    assert_eq!(average(None).to_string(), "null");
}
