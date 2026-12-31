use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use onetdns_core::memory::{Budget, Share};

use crate::api::controls::Controls;
use crate::api::testing::{exchange, test_state};
use crate::api::AppState;

const LIMIT: usize = 64 * 1024;
const ZONES: &str =
    "GET /v1/zones HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n";

fn listing(pieces: usize) -> (AppState, Arc<AtomicUsize>) {
    let written = Arc::new(AtomicUsize::new(0));
    let count = written.clone();
    let st = AppState {
        requests: Arc::new(Budget::new(LIMIT)),
        controls: Arc::new(Controls {
            zones_list: Box::new(move |out| {
                for _ in 0..pieces {
                    out.write_str(&"x".repeat(1024))?;
                    count.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }),
            ..Controls::noop()
        }),
        ..test_state("adm", "ro")
    };
    (st, written)
}

#[test]
fn a_list_over_the_budget_is_refused_before_it_is_built() {
    let (st, written) = listing(usize::MAX);
    let refused = exchange(&st, ZONES);
    assert!(refused.starts_with("HTTP/1.1 500 "), "{refused}");
    assert!(
        refused.ends_with("Response is too large to send"),
        "{refused}"
    );
    assert_eq!(written.load(Ordering::Relaxed), LIMIT / 1024);
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn a_list_that_only_finds_no_room_now_can_be_asked_for_again() {
    let (st, _) = listing(32);
    let other = Share::new(st.requests.clone());
    assert!(other.resize(0, 3 * LIMIT / 4));
    let refused = exchange(&st, ZONES);
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(refused.contains("\r\nretry-after: 1\r\n"), "{refused}");
    drop(other);
    let listed = exchange(&st, ZONES);
    assert!(listed.starts_with("HTTP/1.1 200 OK"), "{}", &listed[..64]);
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn the_metrics_name_the_format_they_are_in() {
    let st = test_state("adm", "ro");
    let metrics = exchange(
        &st,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n",
    );
    assert!(
        metrics.contains("\r\ncontent-type: text/plain; version=0.0.4; charset=utf-8\r\n"),
        "{metrics}"
    );
}

#[test]
fn a_path_without_an_origin_names_no_zone() {
    let st = AppState {
        controls: Arc::new(Controls {
            zone_get: Box::new(|origin, out| Ok(write!(out, "[{origin}]"))),
            ..Controls::noop()
        }),
        ..test_state("adm", "ro")
    };
    let get = |path: &str| {
        exchange(
            &st,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n"),
        )
    };
    assert!(get("/v1/zones/a.test").ends_with("\r\n\r\n[a.test]"));
    let refused = get("/v1/zones/");
    assert!(refused.starts_with("HTTP/1.1 404 "), "{refused}");
}
