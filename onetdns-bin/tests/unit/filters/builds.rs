use super::*;
use std::time::Duration;

use crate::testing::wait_until;

/// Runs a configuration change on another thread while `turn` builds, and returns once the
/// change is done. `install` says whether the change installs its engine.
fn change_during(builds: &FilterBuilds, turn: BuildTurn<'_>, install: bool) {
    std::thread::scope(|scope| {
        let change = scope.spawn(|| {
            let turn = builds.change_turn();
            if install {
                turn.installed();
            }
        });
        wait_until(
            "설정 변경이 기다리는데 도는 재구성이 멈추라는 신호를 받지 못했습니다",
            || turn.superseded(),
        );
        drop(turn);
        change.join().unwrap();
    });
}

#[test]
/// The change reads newer inputs, so the rebuild it stopped has nothing left to do.
fn a_configuration_change_stops_a_running_rebuild_and_stands_in_for_it() {
    let builds = FilterBuilds::default();
    let request = builds.request();
    let turn = builds.rebuild_turn(request).unwrap();
    change_during(&builds, turn, true);
    assert!(
        builds.rebuild_turn(request).is_none(),
        "설정 변경이 반영한 요청을 다시 빌드합니다"
    );
}

#[test]
fn a_rebuild_stopped_for_a_change_that_installed_nothing_runs_again() {
    let builds = FilterBuilds::default();
    let request = builds.request();
    let turn = builds.rebuild_turn(request).unwrap();
    change_during(&builds, turn, false);
    assert!(
        builds.rebuild_turn(request).is_some(),
        "엔진을 바꾸지 못한 설정 변경에 밀린 재구성이 다시 돌지 않습니다"
    );
}

#[test]
/// The rebuild that starts again reflects both requests, so the older one no longer stops it.
fn a_newer_request_stops_the_running_rebuild_and_one_build_covers_both() {
    let builds = FilterBuilds::default();
    let first = builds.request();
    let turn = builds.rebuild_turn(first).unwrap();
    assert!(!turn.superseded());
    let second = builds.request();
    assert!(
        turn.superseded(),
        "새 요청이 들어왔는데 도는 재구성이 멈추지 않습니다"
    );
    drop(turn);

    let turn = builds.rebuild_turn(first).unwrap();
    assert!(
        !turn.superseded(),
        "두 요청을 모두 반영하는 빌드가 다시 멈춥니다"
    );
    turn.installed();
    drop(turn);
    assert!(
        builds.rebuild_turn(second).is_none(),
        "이미 반영한 요청을 다시 빌드합니다"
    );
}

#[test]
/// The change read its inputs before the request, so it cannot stand in for it.
fn a_request_made_while_a_change_builds_still_builds_after_it() {
    let builds = FilterBuilds::default();
    let change = builds.change_turn();
    let request = builds.request();
    change.installed();
    drop(change);
    assert!(
        builds.rebuild_turn(request).is_some(),
        "설정 변경 도중에 들어온 요청을 건너뜁니다"
    );
}

#[test]
fn replacing_a_file_waits_for_the_running_build_without_stopping_it() {
    let builds = FilterBuilds::default();
    let turn = builds.rebuild_turn(builds.request()).unwrap();
    std::thread::scope(|scope| {
        let replace = scope.spawn(|| drop(builds.idle_turn()));
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !replace.is_finished(),
            "빌드가 읽는 파일을 빌드 도중에 바꿉니다"
        );
        assert!(
            !turn.superseded(),
            "파일을 바꾸려고 기다리는 작업이 도는 빌드를 멈춥니다"
        );
        drop(turn);
    });
}
