use super::*;

use onetdns_authority::{parse_zone, ZoneStore};
use onetdns_core::test_scratch::ScratchDir;

const INTERVAL: u64 = 100;

/// A zone that rolls, with the steps taken by hand.
struct Roll {
    _dir: ScratchDir,
    zones: [RollingZone; 1],
    store: ZoneStoreHandle,
}

impl Roll {
    /// In `phase` with its wait over, and the key files that phase holds.
    fn at(phase: Phase) -> Roll {
        let dir = ScratchDir::new();
        let zone = RollingZone {
            origin: Name::from_str("roll.test").unwrap(),
            zsk: dir.join("roll.test.zone.key"),
            algorithm: SignAlgorithm::default(),
        };
        std::fs::write(&zone.zsk, key_pem(1)).unwrap();
        match phase {
            Phase::Stable => {}
            Phase::Publish => std::fs::write(next_path(&zone.zsk), key_pem(2)).unwrap(),
            Phase::Activate => std::fs::write(prev_path(&zone.zsk), key_pem(2)).unwrap(),
        }
        let state = RollState {
            phase,
            since: 0,
            ttl: 0,
        };
        zone.save(state).unwrap();
        let roll = Roll {
            _dir: dir,
            zones: [zone],
            store: Arc::new(onetdns_core::SnapshotCell::from_pointee(
                ZoneStore::default(),
            )),
        };
        roll.serve_ttl(60);
        roll
    }

    fn zone(&self) -> &RollingZone {
        &self.zones[0]
    }

    /// Serves the zone with `ttl` as its longest TTL.
    fn serve_ttl(&self, ttl: u32) {
        let text = format!(
            "$TTL 60\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns {ttl} IN A 192.0.2.1\n"
        );
        self.store.store(Arc::new(ZoneStore::from_iter([parse_zone(
            &text,
            "roll.test",
        )
        .unwrap()])));
    }

    /// One check, with `reload` serving the zones.
    fn check(&self, reload: impl FnOnce() -> Result<(), String>) {
        roll_due(&self.zones, INTERVAL, &self.store, reload);
    }

    fn state(&self) -> RollState {
        self.zone().saved_state().unwrap().unwrap()
    }

    fn end_wait(&self) {
        let ended = RollState {
            since: 0,
            ..self.state()
        };
        self.zone().save(ended).unwrap();
    }

    /// The active, next and old keys.
    fn keys(&self) -> [Option<String>; 3] {
        let zsk = &self.zone().zsk;
        [zsk.clone(), next_path(zsk), prev_path(zsk)].map(|slot| std::fs::read_to_string(slot).ok())
    }
}

fn key_pem(seed: u8) -> String {
    let key = ZoneSigner::generate(Name::root(), [seed; 32]);
    key.to_pkcs8_pem().unwrap().to_string()
}

#[test]
fn a_roll_publishes_the_next_key_signs_with_it_and_drops_the_old_one() {
    let roll = Roll::at(Phase::Stable);
    let [old, ..] = roll.keys();
    let served = |phase| {
        roll.end_wait();
        let mut served = None;
        roll.check(|| {
            served = Some(roll.keys());
            Ok(())
        });
        assert_eq!(roll.state().phase, phase);
        served.expect("기다림이 끝난 단계를 밟지 않았습니다")
    };
    let [active, next, prev] = served(Phase::Publish);
    assert_eq!((active, prev), (old.clone(), None));
    assert!(next.is_some(), "다음 키를 게시하지 않았습니다");
    assert_eq!(
        served(Phase::Activate),
        [next.clone(), None, old],
        "새 키로 서명하면서 이전 키도 게시해야 합니다"
    );
    assert_eq!(served(Phase::Stable), [next, None, None]);
}

#[test]
/// A wait counted from before the zones were served, or for a step they never served, would let
/// the old key leave the DNSKEY set before validators saw the new one sign.
fn a_wait_counts_from_when_the_step_was_served() {
    let roll = Roll::at(Phase::Stable);
    let mut served = 0;
    roll.check(|| {
        let asked = unix_now();
        while unix_now() == asked {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            roll.state().phase,
            Phase::Stable,
            "영역이 답하기 전에 단계를 저장했습니다"
        );
        served = unix_now();
        Ok(())
    });
    assert!(
        roll.state().since >= served,
        "영역이 답하기 전부터 기다린 것으로 쳤습니다"
    );
}

#[test]
/// A stop after the key files changed leaves the same files as a failed reload.
fn a_step_the_zones_did_not_serve_is_finished_at_the_next_check() {
    for (phase, next) in [
        (Phase::Stable, Phase::Publish),
        (Phase::Publish, Phase::Activate),
        (Phase::Activate, Phase::Stable),
    ] {
        let roll = Roll::at(phase);
        roll.check(|| Err("시험용 실패".to_string()));
        assert_eq!(
            roll.state().phase,
            phase,
            "영역이 답하지 못한 단계를 저장했습니다"
        );
        let keys = roll.keys();
        let mut reloads = 0;
        roll.check(|| {
            reloads += 1;
            Ok(())
        });
        assert_eq!(
            (reloads, roll.state().phase, roll.keys()),
            (1, next, keys),
            "멈춘 단계를 그 키 그대로 이어 가지 않았습니다"
        );
    }
}

#[test]
#[cfg(unix)]
/// The flush fails after the state file was replaced, so the state on disk is the new one.
fn a_state_that_was_replaced_but_not_flushed_matches_the_keys() {
    let flushing_fails = |fail| {
        onetdns_core::fs::FAIL_DIRECTORY_SYNC.with(|flag| flag.set(fail));
    };
    let roll = Roll::at(Phase::Stable);
    roll.check(|| {
        flushing_fails(true);
        Ok(())
    });
    flushing_fails(false);
    assert_eq!(roll.state().phase, Phase::Publish);
    let [_, next, _] = roll.keys();
    assert!(
        next.is_some(),
        "게시했다고 저장한 다음 키를 지워 승격할 키가 없습니다"
    );
    roll.end_wait();
    roll.check(|| Ok(()));
    let [active, ..] = roll.keys();
    assert_eq!((roll.state().phase, active), (Phase::Activate, next));
}

#[test]
/// What the old key signed under the higher TTL may still be cached.
fn lowering_the_ttl_does_not_shorten_the_wait_for_the_old_key() {
    for lowered_in in [Phase::Publish, Phase::Activate] {
        let roll = Roll::at(Phase::Stable);
        roll.serve_ttl(7_200);
        for phase in [Phase::Publish, Phase::Activate] {
            roll.check(|| Ok(()));
            assert_eq!(roll.state().phase, phase);
            if phase == lowered_in {
                roll.serve_ttl(60);
            }
            roll.end_wait();
        }
        let waited = |seconds| {
            let since = unix_now() - seconds;
            let state = RollState {
                since,
                ..roll.state()
            };
            roll.zone().save(state).unwrap();
            roll.check(|| Ok(()));
            roll.state().phase
        };
        assert_eq!(
            waited(7_000),
            Phase::Activate,
            "{lowered_in:?} 단계에서 TTL 을 낮추자 이전 키를 일찍 내렸습니다"
        );
        assert_eq!(waited(7_200), Phase::Stable);
        assert_eq!(
            roll.state().ttl,
            60,
            "끝난 교체의 TTL 을 다음 교체까지 가져갔습니다"
        );
    }
}

#[test]
fn a_published_key_that_is_gone_is_published_anew_for_the_whole_wait() {
    let roll = Roll::at(Phase::Publish);
    let next = next_path(&roll.zone().zsk);
    for lost in [None, Some("키가 아닌 글")] {
        match lost {
            Some(text) => std::fs::write(&next, text).unwrap(),
            None => std::fs::remove_file(&next).unwrap(),
        }
        roll.end_wait();
        roll.check(|| Ok(()));
        let RollState { phase, since, .. } = roll.state();
        assert_eq!(phase, Phase::Publish);
        assert!(since > 0, "새로 게시한 키의 대기를 이어서 셌습니다");
        assert!(roll.zone().holds_key(&next).unwrap());
    }
}

#[test]
fn a_state_that_cannot_be_read_stops_the_roll_and_is_kept() {
    let roll = Roll::at(Phase::Stable);
    let state = state_path(&roll.zone().zsk);
    std::fs::remove_file(&state).unwrap();
    std::fs::create_dir(&state).unwrap();
    roll.check(|| panic!("읽지 못한 단계에서 다음 단계로 넘어갔습니다"));
    assert!(state.is_dir());
    assert_eq!(roll.keys(), [Some(key_pem(1)), None, None]);
}

#[test]
fn a_roll_without_a_readable_state_starts_over_from_stable() {
    let roll = Roll::at(Phase::Publish);
    let state = state_path(&roll.zone().zsk);
    for broken in [None, Some("phase publish\nsince 0\n")] {
        match broken {
            Some(text) => std::fs::write(&state, text).unwrap(),
            None => std::fs::remove_file(&state).unwrap(),
        }
        let before = unix_now();
        roll.check(|| panic!("단계를 모르는데 다음 단계를 밟았습니다"));
        let RollState { phase, since, ttl } = roll.state();
        assert_eq!((phase, ttl), (Phase::Stable, 60));
        assert!(since >= before);
    }
}

#[test]
/// A next key of another algorithm would fail the load that activates it.
fn the_next_zsk_keeps_the_zone_algorithm() {
    let mut roll = Roll::at(Phase::Stable);
    for algorithm in [
        SignAlgorithm::EcdsaP256,
        SignAlgorithm::Ed25519,
        SignAlgorithm::MlDsa44,
    ] {
        roll.zones[0].algorithm = algorithm;
        assert_eq!(roll.zone().publish(), Ok(Phase::Publish));
        let [_, next, _] = roll.keys();
        let next = ZoneSigner::from_pkcs8_pem(&next.unwrap(), Name::root()).unwrap();
        assert_eq!(
            next.algorithm(),
            algorithm,
            "다음 ZSK 의 알고리즘이 영역과 달라졌습니다"
        );
    }
}

#[test]
/// A config apply restarts this job while it holds the config write lock, and waits for the
/// old job to end. A generation ending under a config apply stops the job without waking it.
fn a_rollover_told_to_stop_while_waiting_for_the_config_lock_ends_without_a_step() {
    use std::time::{Duration, Instant};

    let roll = Roll::at(Phase::Publish);
    let before = roll.keys();
    let zsk = roll.zone().zsk.clone();
    let cfg = Config {
        zones: vec![onetdns_config::ZoneConfig {
            origin: "roll.test".to_string(),
            file: Some(zsk.with_extension("")),
            dnssec_sign: true,
            dnssec_ksk: Some(zsk.with_extension("ksk")),
            ..Default::default()
        }],
        dnssec_roll_interval_secs: INTERVAL,
        ..Config::default()
    };
    let jobs = Arc::new(JobGroup::default());
    let reload: StoreReload = Arc::new(|_held: &crate::config::ConfigWriteGuard<'_>| Ok(()));
    let restart = rollover_restart(jobs.clone(), roll.store.clone(), reload);
    restart(&cfg).unwrap()();

    let held = config_write_lock().lock();
    // The job checks after a second, then waits for the lock.
    std::thread::sleep(Duration::from_millis(1500));
    let applying = {
        let (restart, cfg) = (restart.clone(), cfg.clone());
        std::thread::spawn(move || restart(&cfg).map(|start| start()))
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !applying.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let restarted = applying.is_finished();
    let while_held = roll.keys();
    // The job the restart started waits for the lock in turn.
    std::thread::sleep(Duration::from_millis(1500));
    jobs.replace_all(None);
    drop(held);
    jobs.retire_all();
    applying.join().unwrap().unwrap();
    assert!(
        restarted,
        "설정 쓰기 잠금을 쥔 설정 적용이 그 잠금을 기다리는 교체 작업을 기다렸습니다"
    );
    assert_eq!(
        while_held, before,
        "다른 쪽이 설정 쓰기 잠금을 쥔 동안 교체 작업이 키를 바꿨습니다"
    );
    assert_eq!(
        roll.keys(),
        before,
        "멈추라는 신호를 받은 교체 작업이 잠금을 얻은 뒤 단계를 밟았습니다"
    );
}

#[test]
fn state_roundtrips() {
    let s = RollState {
        phase: Phase::Activate,
        since: 1_700_000_000,
        ttl: 86_400,
    };
    assert_eq!(RollState::parse(&s.serialize()), Some(s));
    assert_eq!(
        RollState::parse("later 1\nphase stable\nsince 1\nttl 2\n"),
        Some(RollState {
            phase: Phase::Stable,
            since: 1,
            ttl: 2,
        })
    );
    for broken in [
        "garbage",
        "phase stable\nsince 1\n",
        "phase stable\nttl 1\n",
        "phase stable\nsince 1\nsince 2\nttl 1\n",
        "phase retire\nsince 1\nttl 1\n",
        "phase stable\nsince +1\nttl 1\n",
        "phase stable\nsince 1\nttl \n",
    ] {
        assert!(RollState::parse(broken).is_none(), "{broken}");
    }
}

#[test]
fn path_slots() {
    let p = Path::new("/etc/onetdns/example.com.zone.key");
    assert_eq!(
        [next_path(p), prev_path(p), state_path(p)],
        ["next", "prev", "roll"]
            .map(|slot| PathBuf::from(format!("/etc/onetdns/example.com.zone.key.{slot}")))
    );
}

#[test]
/// A short period must not end a wait before validators drop what they cached.
fn waits_scale_with_the_period_and_outlast_cached_keys_and_signatures() {
    let waits = |interval| {
        [Phase::Stable, Phase::Publish, Phase::Activate].map(|phase| {
            let state = RollState {
                phase,
                since: 0,
                ttl: 86_400,
            };
            state.wait(interval)
        })
    };
    let month = 30 * 86_400;
    assert_eq!(waits(month), [month, month / 24, month / 12]);
    assert_eq!(waits(60), [60, u64::from(DNSKEY_TTL), 86_400]);
}
