//! Whose turn it is to build the filter, so one build runs at a time and the newest inputs win.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use onetdns_core::MutexExt;

#[derive(Default)]
struct BuildQueue {
    running: bool,
    /// Configuration changes waiting for the turn. They go before rebuilds, and a running rebuild
    /// stops for them.
    changes_waiting: usize,
    /// Rebuild requests so far. A build reflects every request made before it started.
    requests: u64,
    /// The requests the installed engine reflects.
    covered: u64,
}

/// Runs one filter build at a time, so a build that started earlier cannot replace a newer engine.
/// A rebuild stops at its next checkpoint once a newer request or a configuration change waits:
/// that build reads newer inputs, and its engine would replace this one anyway.
#[derive(Default)]
pub(crate) struct FilterBuilds {
    queue: Mutex<BuildQueue>,
    free: Condvar,
}

/// The right to build. Dropping it lets the next build run.
pub(crate) struct BuildTurn<'a> {
    builds: &'a FilterBuilds,
    /// The requests made before this build started.
    reflects: u64,
}

impl FilterBuilds {
    pub(super) fn request(&self) -> u64 {
        let mut queue = self.queue.lock_recover();
        queue.requests += 1;
        queue.requests
    }

    /// `None` once an installed engine reflects `request`.
    pub(super) fn rebuild_turn(&self, request: u64) -> Option<BuildTurn<'_>> {
        let queue = self.wait_while(|queue| queue.running || queue.changes_waiting > 0);
        (queue.covered < request).then(|| self.begin(queue))
    }

    /// For a configuration change, which goes ahead of waiting rebuilds and stops a running one.
    pub(crate) fn change_turn(&self) -> BuildTurn<'_> {
        self.queue.lock_recover().changes_waiting += 1;
        let mut queue = self.wait_while(|queue| queue.running);
        queue.changes_waiting -= 1;
        self.begin(queue)
    }

    /// For replacing a file that builds read. It waits for a running build instead of stopping it.
    pub(super) fn idle_turn(&self) -> BuildTurn<'_> {
        self.begin(self.wait_while(|queue| queue.running || queue.changes_waiting > 0))
    }

    fn wait_while(&self, busy: impl Fn(&BuildQueue) -> bool) -> MutexGuard<'_, BuildQueue> {
        self.free
            .wait_while(self.queue.lock_recover(), |queue| busy(queue))
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn begin(&self, mut queue: MutexGuard<'_, BuildQueue>) -> BuildTurn<'_> {
        queue.running = true;
        BuildTurn {
            builds: self,
            reflects: queue.requests,
        }
    }
}

impl BuildTurn<'_> {
    pub(super) fn superseded(&self) -> bool {
        let queue = self.builds.queue.lock_recover();
        queue.requests > self.reflects || queue.changes_waiting > 0
    }

    /// Records that the engine this turn built is the one running.
    pub(crate) fn installed(&self) {
        let mut queue = self.builds.queue.lock_recover();
        queue.covered = queue.covered.max(self.reflects);
    }
}

impl Drop for BuildTurn<'_> {
    fn drop(&mut self) {
        self.builds.queue.lock_recover().running = false;
        self.builds.free.notify_all();
    }
}

#[cfg(test)]
mod tests {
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
}
