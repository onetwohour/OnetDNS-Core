use super::*;
use crate::update::manifest::Asset;

fn status_for(release_check: bool, channel: UpdateChannel) -> onetdns_core::json::Json {
    let cfg = Config {
        release_check,
        update_channel: channel,
        ..Config::default()
    };
    onetdns_core::json::parse(&status_json(&cfg)).expect("상태 JSON")
}

fn found(version: &str) {
    *LAST.lock_recover() = Some(Checked {
        at: 1,
        channel: UpdateChannel::Stable,
        outcome: Ok(Finding::Available(Release {
            version: version.to_string(),
            asset: Asset {
                target: "x86_64-unknown-linux-musl".to_string(),
                file: manifest::asset_file_name(version, "x86_64-unknown-linux-musl"),
                size: 1,
                sha256: [0; 32],
            },
        })),
    });
}

#[test]
/// Both are process-wide state, so one test checks them in turn.
fn tasks_run_one_at_a_time_and_apply_only_the_checked_version() {
    let check = begin(Task::Check).expect("첫 작업");
    assert_eq!(check.task(), Task::Check);
    let refused = begin(Task::Apply)
        .err()
        .expect("두 번째 작업은 거절해야 합니다");
    assert!(refused.contains("check"), "{refused}");
    assert_eq!(
        status_for(true, UpdateChannel::Stable)
            .get("task")
            .and_then(|task| task.as_str()),
        Some("check")
    );
    drop(check);
    drop(begin(Task::Rollback).expect("앞 작업이 끝난 뒤"));

    *LAST.lock_recover() = None;
    assert!(
        confirmed("0.2.0", UpdateChannel::Stable).is_err(),
        "확인한 적이 없습니다"
    );
    found("0.2.0");
    assert_eq!(
        confirmed("0.2.0", UpdateChannel::Stable).map(|release| release.version),
        Ok("0.2.0".to_string())
    );
    assert!(
        confirmed("0.2.0", UpdateChannel::Alpha).is_err(),
        "다른 채널에서 확인한 결과"
    );
    assert!(matches!(
        status_for(true, UpdateChannel::Alpha).get("result"),
        Some(onetdns_core::json::Json::Null)
    ));
    let other = confirmed("0.3.0", UpdateChannel::Stable).expect_err("다른 버전");
    assert!(other.contains("0.2.0"), "{other}");
    *LAST.lock_recover() = Some(Checked {
        at: 2,
        channel: UpdateChannel::Stable,
        outcome: Err("network down".to_string()),
    });
    assert!(
        confirmed("0.2.0", UpdateChannel::Stable).is_err(),
        "확인이 실패한 뒤"
    );

    found("0.2.0");
    let status = status_for(false, UpdateChannel::Stable);
    assert_eq!(
        status.get("result").and_then(|value| value.as_str()),
        Some("available")
    );
    assert_eq!(
        status.get("new_version").and_then(|value| value.as_str()),
        Some("0.2.0")
    );
    assert_eq!(
        status.get("release_url").and_then(|value| value.as_str()),
        Some("https://github.com/onetwohour/OnetDNS-Core/releases/tag/v0.2.0")
    );
    assert_eq!(
        status.get("version").and_then(|value| value.as_str()),
        Some(VERSION)
    );
    assert!(matches!(
        status.get("release_check"),
        Some(onetdns_core::json::Json::Bool(false))
    ));
    assert_eq!(
        status.get("channel").and_then(|value| value.as_str()),
        Some("stable")
    );
    assert!(matches!(
        status.get("task"),
        Some(onetdns_core::json::Json::Null)
    ));
    *LAST.lock_recover() = None;
}

#[test]
/// Updating one node of a Raft cluster keeps it apart from the others until they match it, so
/// the dashboard says so before it asks to apply.
fn the_status_says_whether_raft_peers_share_this_nodes_settings() {
    let clustered = |cfg: &Config| {
        let status = onetdns_core::json::parse(&status_json(cfg)).expect("상태 JSON");
        match status.get("clustered") {
            Some(onetdns_core::json::Json::Bool(clustered)) => *clustered,
            other => panic!("clustered 가 참거짓이 아닙니다: {other:?}"),
        }
    };
    let mut cfg = Config::default();
    assert!(!clustered(&cfg), "Raft 를 켜지 않은 노드");
    cfg.cluster_raft = true;
    assert!(!clustered(&cfg), "다른 노드가 없는 Raft 노드");
    cfg.cluster_raft_peers = vec![format!("2@192.0.2.20:7002#{}", "0".repeat(64))];
    assert!(clustered(&cfg), "다른 Raft 노드가 있는 노드");
}

#[test]
fn builds_without_a_release_target_do_not_participate() {
    if RELEASE_TARGET.is_some() {
        return;
    }
    let reason = participation().expect_err("참여하지 않아야 합니다");
    assert!(reason.contains("official release build"), "{reason}");
}
