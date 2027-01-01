use super::*;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_config::restart::RestartHook;
use onetdns_config::Config;
use onetdns_core::test_time::wait_until;
use onetdns_core::SnapshotCell;

fn part(
    failures: usize,
) -> (
    RestartSlot,
    RestartHook,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = starts.clone();
    let hook: RestartHook = Arc::new(move |_: &Config| {
        if counted.fetch_add(1, Ordering::SeqCst) < failures {
            Err("the port is still held".to_string())
        } else {
            Ok(())
        }
    });
    (Arc::default(), hook, starts)
}

fn due_now(exclusive: &Exclusive) -> Duration {
    let mut stalled = exclusive.stalled.lock_recover();
    let waiting = stalled.as_mut().expect("다시 시도할 기능이 없습니다");
    waiting.due = Instant::now();
    waiting.wait
}

#[test]
fn a_failed_handoff_restarts_every_exclusive_part_and_retries_the_failed_ones() {
    let mut exclusive = Exclusive::new(GenerationJobs::new(Default::default()), true);
    let (failing, hook, failing_starts) = part(2);
    assert!(!exclusive.install_restart_only(&failing, hook));
    let (later, hook, later_starts) = part(0);
    assert!(!exclusive.install_restart_only(&later, hook));
    let runtime = SnapshotCell::from_pointee(Config::default());
    let starts = || failing_starts.load(Ordering::SeqCst);

    exclusive.restart(&runtime.load());
    assert_eq!(
        later_starts.load(Ordering::SeqCst),
        1,
        "앞 기능이 실패하자 뒤 기능을 다시 띄우지 않았습니다"
    );
    if let Some(waiting) = exclusive.stalled.lock_recover().as_mut() {
        waiting.due = Instant::now() + Duration::from_secs(3_600);
    }
    let wait = FIRST_RETRY;
    let next = exclusive.retry(&runtime).unwrap();
    assert!(next > Instant::now() + wait);
    assert_eq!(starts(), 1, "기다리는 시간이 지나기 전에 다시 시도했습니다");

    assert_eq!(due_now(&exclusive), wait);
    let applying = runtime_config_update_lock().lock_recover();
    let put_off = exclusive.retry(&runtime).unwrap();
    assert!(Instant::now() < put_off && put_off <= Instant::now() + wait);
    assert_eq!(starts(), 1, "설정을 적용하는 중에 다시 시도했습니다");
    drop(applying);
    wait_until(
        "실패한 기능을 다시 시도하지 않았습니다",
        || {
            exclusive.retry(&runtime);
            starts() == 2
        },
    );
    assert_eq!(
        due_now(&exclusive),
        FIRST_RETRY * 2,
        "다시 실패한 기능의 기다림이 늘지 않았습니다"
    );
    wait_until(
        "한 번 더 실패한 기능을 다시 시도하지 않았습니다",
        || {
            exclusive.retry(&runtime);
            starts() == 3
        },
    );
    assert!(
        exclusive.stalled.lock_recover().is_none(),
        "다시 띄운 기능을 계속 다시 시도합니다"
    );
    assert_eq!(
        later_starts.load(Ordering::SeqCst),
        1,
        "이미 띄운 기능을 다시 시도했습니다"
    );
}
