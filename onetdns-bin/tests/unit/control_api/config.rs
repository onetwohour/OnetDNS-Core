use std::path::Path;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_time::WAIT;
use onetdns_core::SecretString;

use crate::apply::{config_status_json, file_runs, saved_config_etag, write_saved_config};

#[test]
fn requests_reading_the_config_take_turns() {
    let dir = ScratchDir::new();
    let path = dir.join(crate::CONFIG_FILE_NAME);
    std::fs::write(&path, "cache_size = 4096\n").unwrap();
    let runtime = || Config::from_toml_str("upstreams = [\"192.0.2.1\"]\n").unwrap();
    let readers: [(&str, fn(&Path, &Config)); 6] = [
        ("미리보기", |path, _| {
            let _ = super::current_config_text(Some(path), &SecretString::default());
        }),
        (
            "설정 파일 없이 시작한 서버의 미리보기",
            |_, _| {
                let _ = super::current_config_text(None, &SecretString::default());
            },
        ),
        ("저장된 설정", |path, runtime| {
            let _ = write_saved_config(Some(path), runtime, &mut String::new());
        }),
        ("저장된 설정의 태그", |path, _| {
            let _ = saved_config_etag(Some(path));
        }),
        ("설정 상태", |path, runtime| {
            let runtime = std::sync::Arc::new(runtime.clone());
            let _ = config_status_json(
                Some(path),
                &runtime,
                &Default::default(),
                &Default::default(),
            );
        }),
        (
            "새 버전으로 다시 시작하기 전의 검사",
            |path, runtime| {
                let _ = file_runs(Some(path), runtime);
            },
        ),
    ];
    for (name, read) in readers {
        let held = super::SavedText::read(&path).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let reader = std::thread::spawn({
            let path = path.clone();
            move || {
                read(&path, &runtime());
                let _ = done.send(());
            }
        });
        let early = finished.recv_timeout(Duration::from_millis(20)).is_ok();
        drop(held);
        assert!(
            !early,
            "{name}: 다른 요청이 설정을 쥔 동안 설정을 읽었습니다"
        );
        assert!(
            finished.recv_timeout(WAIT).is_ok(),
            "{name}: 앞의 요청이 설정을 놓은 뒤에도 읽지 못했습니다"
        );
        reader.join().unwrap();
    }
}

#[test]
fn a_value_with_a_unit_is_saved_as_written() {
    let pairs =
        super::config_patch(r#"{"querylog_retention_secs":"90d","querylog_max_bytes":"512MiB"}"#)
            .unwrap();
    let text = super::apply_config_patch("workers = 1\n", &pairs).unwrap();
    assert!(text.contains("querylog_retention_secs = \"90d\""), "{text}");
    let cfg = onetdns_config::Config::from_toml_str(&text).unwrap();
    assert_eq!(cfg.querylog_retention_secs, 90 * 86_400);
    assert_eq!(cfg.querylog_max_bytes, 512 << 20);
}

#[test]
fn a_change_report_tells_the_file_from_what_runs() {
    let active = Config::from_toml_str("min_ttl = 10\nmax_ttl = 60\n").unwrap();
    let file = "min_ttl = 20\nmax_ttl = 60\n";
    let proposed = "min_ttl = 20\nblocked_response_ttl = 7\nrun_as_user = \"nobody\"\n";
    assert_eq!(
        super::change_report(&active, file, proposed).unwrap(),
        "{\"added\":[\"blocked_response_ttl\",\"run_as_user\"],\"removed\":[\"max_ttl\"],\"changed\":[],\
          \"effective_changed\":[\"blocked_response_ttl\",\"max_ttl\",\"min_ttl\",\"run_as_user\"],\
          \"hot_reload\":[\"blocked_response_ttl\",\"max_ttl\",\"min_ttl\"],\
          \"service_restart\":[\"run_as_user\"],\"restart_required\":true}"
    );
}
