use super::*;
use crate::zones::secondary::testing::{catalog_entry, zone_name};

const PRIMARY: &str = "192.0.2.53:53";

impl Schedule {
    pub(crate) fn waiting(&self) -> usize {
        self.primaries
            .values()
            .map(|primary| primary.waiting.len())
            .sum()
    }
}

fn next_waiting(schedule: &mut Schedule) -> Option<SecondaryRefreshJob> {
    schedule
        .pop_waiting(PRIMARY.parse().unwrap())
        .map(|(job, _)| job)
}

fn catalog_member(origin: &str) -> Arc<XferEntry> {
    let catalog = catalog_entry("catalog.test", PRIMARY.parse().unwrap());
    Arc::new(catalog.member(zone_name(origin)))
}

fn origin_of(job: Option<SecondaryRefreshJob>) -> Option<String> {
    job.map(|job| job.entry.name.to_ascii_lower())
}

fn expired(schedule: &mut Schedule, now: u64) -> Vec<String> {
    std::iter::from_fn(|| schedule.pop_expired(now))
        .map(|entry| entry.name.to_ascii_lower())
        .collect()
}

#[test]
fn due_zones_leave_in_check_order_once_until_their_job_returns() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("late.test"), 300, None);
    schedule.add(catalog_member("early.test"), 100, None);
    schedule.add(catalog_member("tie.test"), 100, None);

    assert_eq!(
        origin_of(schedule.pop_due(99)),
        None,
        "확인 시각 전에는 꺼내지 않습니다"
    );
    let early = schedule.pop_due(100).unwrap();
    assert_eq!(early.entry.name.to_ascii_lower(), "early.test");
    assert_eq!(
        origin_of(schedule.pop_due(100)).as_deref(),
        Some("tie.test"),
        "확인 시각이 같으면 먼저 더한 영역이 먼저 나옵니다"
    );
    assert_eq!(
        origin_of(schedule.pop_due(1_000)).as_deref(),
        Some("late.test")
    );
    assert_eq!(
        origin_of(schedule.pop_due(1_000)),
        None,
        "작업이 나가 있는 영역은 다시 꺼내지 않습니다"
    );

    schedule.finish(&early, 1_000, Checked::Unchanged, Some(60), None);
    assert_eq!(origin_of(schedule.pop_due(1_059)), None);
    assert_eq!(
        origin_of(schedule.pop_due(1_060)).as_deref(),
        Some("early.test"),
        "작업이 돌아오면 다음 확인 시각에 다시 나옵니다"
    );
}

#[test]
fn notify_moves_a_zone_ahead_in_every_stage() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("queued.test"), 0, None);
    schedule.add(catalog_member("notified.test"), 0, None);
    schedule.add(catalog_member("probed.test"), 5, None);
    schedule.add(catalog_member("idle.test"), 86_400, None);
    for _ in 0..2 {
        let job = schedule.pop_due(0).unwrap();
        schedule.wait(job, Some(2));
    }
    schedule.kick(&zone_name("notified.test"), 10);
    let notified = next_waiting(&mut schedule).unwrap();
    assert!(
        notified.entry.name == zone_name("notified.test") && notified.priority,
        "NOTIFY를 받은 전송은 먼저 기다리던 전송보다 앞서 갑니다"
    );
    assert_eq!(
        origin_of(next_waiting(&mut schedule)).as_deref(),
        Some("queued.test")
    );

    let probed = schedule.pop_due(10).unwrap();
    assert!(!schedule.goes_first(&probed));
    schedule.kick(&zone_name("probed.test"), 10);
    assert!(
        schedule.goes_first(&probed),
        "질의 중에 NOTIFY를 받은 영역은 그 작업부터 앞서 갑니다"
    );
    schedule.wait(probed, Some(3));
    assert_eq!(
        origin_of(next_waiting(&mut schedule)).as_deref(),
        Some("probed.test")
    );

    schedule.kick(&zone_name("idle.test"), 10);
    let idle = schedule
        .pop_due(10)
        .expect("다음 확인을 기다리던 영역도 NOTIFY를 받으면 바로 확인합니다");
    assert!(idle.entry.name == zone_name("idle.test") && idle.priority);

    schedule.kick(&zone_name("idle.test"), 20);
    schedule.finish(&idle, 30, Checked::Updated, Some(3_600), None);
    let again = schedule.pop_due(30).expect(
        "작업이 새 영역을 받아 오는 사이에 NOTIFY가 오면, 작업이 돌아오자마자 다시 확인합니다",
    );
    assert!(again.entry.name == zone_name("idle.test") && again.priority);
    schedule.finish(&again, 40, Checked::Unchanged, Some(3_600), None);
    assert!(
        schedule.pop_due(3_639).is_none(),
        "다시 확인한 뒤에는 평소 주기로 돌아갑니다"
    );
}

#[test]
fn notify_checks_that_find_nothing_back_off_to_the_regular_delay() {
    let name = zone_name("flooded.test");
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("flooded.test"), 3_600, None);
    let mut checked_at = Vec::new();
    for now in 0..10_000 {
        schedule.kick(&name, now);
        if let Some(job) = schedule.pop_due(now) {
            checked_at.push(now);
            schedule.kick(&name, now);
            schedule.finish(&job, now, Checked::Unchanged, Some(3_600), None);
        }
    }
    assert_eq!(
        checked_at,
        [0, 1, 3, 7, 15, 31, 63, 127, 255, 511, 1_023, 2_047, 4_095, 7_695],
        "아무것도 찾지 못한 확인마다 다음 확인까지 기다리는 시간이 평소 주기까지 두 배로 늘어납니다"
    );

    let job = schedule.pop_due(11_295).unwrap();
    schedule.finish(&job, 11_295, Checked::Unchanged, Some(3_600), None);
    let quiet = schedule.pop_due(14_895).unwrap();
    assert!(!quiet.notified);
    schedule.finish(&quiet, 14_895, Checked::Unchanged, Some(3_600), None);
    schedule.kick(&name, 14_896);
    assert!(
        schedule.pop_due(14_896).is_some(),
        "NOTIFY 없이 지난 확인 뒤에는 NOTIFY를 받으면 다시 바로 확인합니다"
    );
}

#[test]
fn a_zone_not_held_is_asked_for_less_often_while_it_cannot_be_had() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("absent.test"), 0, None);
    let mut now = 0;
    let mut waits = Vec::new();
    for delay in [None, None, None, None, None, None, Some(3_600), None] {
        let job = schedule.pop_due(now).unwrap();
        schedule.finish(&job, now, Checked::Failed, delay, None);
        let next = schedule.wake_at().unwrap();
        waits.push(next - now);
        now = next;
    }
    assert_eq!(
        waits,
        [15, 30, 60, 120, 240, 300, 3_600, 15],
        "SOA가 있으면 그 SOA의 시간을 따르고, 없으면 두 배씩 늘려 기다립니다"
    );
}

#[test]
fn a_member_that_left_and_came_back_is_not_bound_by_its_old_job() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("out.test"), 0, None);
    schedule.add(catalog_member("queued.test"), 0, None);
    schedule.add(catalog_member("waits.test"), 0, None);
    schedule.add(catalog_member("idle.test"), 100, Some(300));
    schedule.add(catalog_member("stays.test"), 500, Some(600));
    let out = schedule.pop_due(0).unwrap();
    for _ in 0..2 {
        let job = schedule.pop_due(0).unwrap();
        schedule.wait(job, Some(2));
    }

    let mut staying = [zone_name("stays.test"), zone_name("waits.test")];
    staying.sort();
    let gone = schedule.remove_members(&zone_name("catalog.test"), &staying);
    assert_eq!(gone.len(), 3, "목록에 남은 구성원만 그대로 둡니다");
    assert_eq!(
        schedule.zones_at(PRIMARY.parse().unwrap()),
        2,
        "빠진 구성원은 프라이머리가 맡은 영역 수에서도 빠집니다"
    );
    assert_eq!(
        origin_of(next_waiting(&mut schedule)).as_deref(),
        Some("waits.test"),
        "빠진 구성원의 전송은 대기열에서도 빠집니다"
    );
    assert_eq!(
        origin_of(schedule.pop_due(u64::MAX)).as_deref(),
        Some("stays.test"),
        "빠진 구성원은 확인 일정에서도 빠집니다"
    );
    assert_eq!(
        expired(&mut schedule, u64::MAX),
        ["stays.test"],
        "빠진 구성원은 만료 일정에서도 빠집니다"
    );

    schedule.add(catalog_member("out.test"), 100, None);
    assert!(
        !schedule.is_current(&out),
        "다시 들어온 구성원은 빠지기 전에 만든 작업을 받지 않습니다"
    );
    schedule.finish(&out, 0, Checked::Unchanged, Some(0), None);
    assert_eq!(
        origin_of(schedule.pop_due(99)),
        None,
        "옛 작업이 새 항목의 일정을 바꾸면 안 됩니다"
    );
    assert_eq!(
        origin_of(schedule.pop_due(100)).as_deref(),
        Some("out.test")
    );
}

#[test]
fn a_held_zone_expires_on_time_while_its_check_is_out() {
    let mut schedule = Schedule::default();
    schedule.add(catalog_member("cached.test"), 10_000, Some(700));
    schedule.add(catalog_member("held.test"), 0, Some(700));
    schedule.add(catalog_member("new.test"), 10_000, None);
    let held = schedule.pop_due(0).unwrap();
    schedule.finish(&held, 200, Checked::Unchanged, Some(300), Some(600));
    let held = schedule.pop_due(500).unwrap();
    schedule.finish(&held, 600, Checked::Failed, Some(60), Some(600));
    let _out = schedule.pop_due(660).unwrap();

    assert_eq!(
        schedule.wake_at(),
        Some(701),
        "확인보다 만료가 먼저면 expire 가 지난 첫 초에 깨어나야 합니다"
    );
    assert_eq!(expired(&mut schedule, 700), Vec::<String>::new());
    assert_eq!(
        expired(&mut schedule, 701),
        ["cached.test"],
        "받아 둔 영역은 확인하기 전에도 expire 가 지나면 만료합니다"
    );
    assert_eq!(
        expired(&mut schedule, 800),
        Vec::<String>::new(),
        "expire 는 마지막으로 성공한 확인부터 셉니다"
    );
    assert_eq!(
        expired(&mut schedule, 801),
        ["held.test"],
        "실패한 확인은 시계를 되돌리지 않고, 확인이 나가 있어도 제때 만료합니다"
    );
    assert_eq!(
        schedule.wake_at(),
        Some(10_000),
        "만료할 영역이 없으면 다음 확인 시각에 깨어나야 합니다"
    );
    assert_eq!(
        expired(&mut schedule, u64::MAX),
        Vec::<String>::new(),
        "만료는 한 번만 알리고, 받아 둔 영역이 없으면 만료하지 않습니다"
    );
}
