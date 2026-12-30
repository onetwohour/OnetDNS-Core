use super::*;
use std::net::SocketAddr;

use crate::generation::StartFailure;
use crate::CONFIG_FILE_NAME;
use onetdns_core::test_scratch::ScratchDir;

/// A file in its own directory, removed with it.
struct ConfigFile {
    _dir: ScratchDir,
    path: std::path::PathBuf,
}

impl ConfigFile {
    fn new(text: &str) -> Self {
        let dir = ScratchDir::new();
        let path = dir.join(CONFIG_FILE_NAME);
        std::fs::write(&path, text).unwrap();
        Self { _dir: dir, path }
    }

    fn write(&self, text: &str) {
        std::fs::write(&self.path, text).unwrap();
    }
}

/// The status a first look finds, with nothing found before.
fn status_of(
    path: Option<&std::path::Path>,
    runtime: &Config,
    failed: &StartFailureSlot,
) -> String {
    let runtime = Arc::new(runtime.clone());
    config_status_json(path, &runtime, failed, &StatusMemo::default())
}

#[test]
/// The dashboard asks every few seconds. While the file and the running config stay as they
/// were, the answer found for them stands: asking again reads and hashes the file, but builds
/// no config from it.
fn an_unchanged_file_is_not_read_into_a_config_again() {
    let rules: Vec<String> = (0..1000)
        .map(|rule| format!("\"ads{rule}.test\""))
        .collect();
    let text = format!("block_rules = [{}]\n", rules.join(","));
    let file = ConfigFile::new(&text);
    let runtime = Arc::new(Config::from_toml_str(&text).unwrap());
    let (failed, memo) = (StartFailureSlot::default(), StatusMemo::default());
    let status = |runtime| config_status_json(Some(&file.path), runtime, &failed, &memo);
    let made = |run: &dyn Fn()| {
        let before = crate::testing::allocations::on_this_thread();
        run();
        crate::testing::allocations::on_this_thread() - before
    };

    let first = status(&runtime);
    assert!(first.contains("\"in_sync\":true"), "{first}");
    let build = made(&|| drop(Config::from_toml_str(&text)));
    let again = made(&|| assert_eq!(status(&runtime), first));
    assert!(
        again < build,
        "다시 물을 때 {again}번, 설정을 만들 때 {build}번 할당했습니다"
    );

    file.write("block_rules = []\n");
    let changed = status(&runtime);
    assert!(changed.contains("\"in_sync\":false"), "파일");
    assert_eq!(status(&runtime), changed, "기억한 답");
    let emptied = Arc::new(Config::from_toml_str("block_rules = []\n").unwrap());
    assert!(
        status(&emptied).contains("\"in_sync\":true"),
        "실행 중인 설정"
    );
    assert!(
        status(&runtime).contains("\"in_sync\":false"),
        "되돌린 설정"
    );
}

#[test]
fn desired_config_reports_invalid_disk_file_instead_of_runtime_fallback() {
    let file = ConfigFile::new("backend = [broken");
    let runtime =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"1.1.1.1\"]\n").unwrap();

    let desired = saved_config(Some(&file.path), &runtime).json;

    assert!(desired.contains("\"_valid\":false"));
    assert!(desired.contains("\"_source\":\"disk\""));
    assert!(!desired.contains("\"upstreams\":[\"1.1.1.1\"]"));
}

#[test]
fn the_saved_config_is_tagged_with_the_text_it_was_read_from() {
    let file = ConfigFile::new("cache_size = 4096\n");
    let runtime =
        Config::from_toml_str("backend = \"forward\"\nupstreams = [\"1.1.1.1\"]\n").unwrap();
    let tag = || saved_config_etag(Some(&file.path));

    let saved = saved_config(Some(&file.path), &runtime);
    assert!(saved.etag.is_some());
    assert_eq!(saved.etag, tag());
    file.write("cache_size = 8192\n");
    assert_ne!(tag(), saved.etag);
    file.write("backend = [broken");
    let broken = saved_config(Some(&file.path), &runtime);
    assert!(broken.json.contains("\"_valid\":false"));
    assert_eq!(
        broken.etag,
        tag(),
        "a file that does not parse can still be fixed in place"
    );
    assert_eq!(saved_config(None, &runtime).etag, None);
    assert_eq!(saved_config_etag(None), None);
}

#[test]
fn web_dashboard_default_listener_does_not_create_false_config_drift() {
    let desired = Config::from_toml_str("cache_size = 4096\n").unwrap();
    let mut runtime = desired.clone();
    runtime.control_listen = Some(SocketAddr::from(([127, 0, 0, 1], 8553)));

    let (changed, _) = config_changed_keys_for_status(&runtime, &desired);
    assert!(
        changed.is_empty(),
        "runtime-only dashboard default: {changed:?}"
    );
}

#[test]
/// A restart opens the default dashboard for a config without an address; applied, so does it.
fn removing_a_custom_dashboard_address_moves_it_to_the_default() {
    let desired = Config::from_toml_str("cache_size = 4096\n").unwrap();
    let mut runtime = desired.clone();
    runtime.control_listen = Some(SocketAddr::from(([0, 0, 0, 0], 9553)));
    let normalized = normalize_config_for_comparison(&runtime, &desired);
    assert_eq!(
        normalized.control_listen,
        Some(crate::DEFAULT_CONTROL_LISTEN),
        "대시보드를 닫았습니다"
    );
}

#[test]
fn explicit_control_listener_change_is_still_reported() {
    let desired = Config::from_toml_str(
        "control_listen = \"127.0.0.1:9553\"\ncontrol_token = \"unit-test-token-0123456789\"\n",
    )
    .unwrap();
    let mut runtime = desired.clone();
    runtime.control_listen = Some(SocketAddr::from(([127, 0, 0, 1], 8553)));

    let (changed, _) = config_changed_keys_for_status(&runtime, &desired);
    assert!(
        changed.contains(&"control_listen".to_string()),
        "{changed:?}"
    );
}

#[test]
fn config_status_detects_disk_runtime_divergence() {
    let base = "upstreams = [\"1.1.1.1\"]\ncache_size = 4096\n";
    let file = ConfigFile::new(base);
    let runtime = Config::from_toml_str(base).unwrap();
    let failed = StartFailureSlot::default();

    let status = status_of(Some(&file.path), &runtime, &failed);
    assert!(status.contains("\"in_sync\":true"), "{status}");

    file.write("upstreams = [\"1.1.1.1\"]\ncache_size = 8192\n");
    let status = status_of(Some(&file.path), &runtime, &failed);
    assert!(status.contains("\"in_sync\":false"), "{status}");
    assert!(status.contains("cache_size"), "{status}");
    assert!(
        status.contains("\"service_restart\":[],\"restart_required\":false"),
        "클라이언트 경로가 없으면 체인 설정은 무중단입니다: {status}"
    );
    assert!(
        status.contains("\"conditional_hot_reload_keys\":[\"clients\"]"),
        "{status}"
    );

    file.write("cache_size = [broken");
    let status = status_of(Some(&file.path), &runtime, &failed);
    assert!(status.contains("\"in_sync\":false"), "{status}");
    assert!(status.contains("error"), "{status}");
}

#[test]
/// The dashboard compares it with the `ETag` header of the settings it read.
fn config_status_carries_the_tag_of_the_file() {
    let file = ConfigFile::new("");
    let runtime = Config::from_toml_str("").unwrap();
    let status = |path| status_of(path, &runtime, &StartFailureSlot::default());

    for text in ["cache_size = 4096\n", "cache_size = [broken"] {
        file.write(text);
        let tag = saved_config_etag(Some(&file.path)).unwrap();
        let status = status(Some(file.path.as_path()));
        assert!(
            status.contains(&format!(r#""etag":"\"{tag}\"""#)),
            "{status}"
        );
    }
    assert!(status(None).contains("\"etag\":null"));
}

#[test]
/// The error belongs to the text that failed; once the file changes, it no longer says why.
fn config_status_gives_the_start_error_of_the_file_as_it_is() {
    let failed = "cache_size = 8192\n";
    let file = ConfigFile::new(failed);
    let runtime = Config::from_toml_str("cache_size = 4096\n").unwrap();
    let slot = StartFailureSlot::default();
    *slot.lock_recover() = Some(StartFailure {
        text: failed.into(),
        error: "could not bind 127.0.0.1:53".to_string(),
    });

    let status = status_of(Some(&file.path), &runtime, &slot);
    assert!(
        status.contains("\"start_error\":\"could not bind 127.0.0.1:53\""),
        "{status}"
    );

    file.write("cache_size = 2048\n");
    let status = status_of(Some(&file.path), &runtime, &slot);
    assert!(status.contains("\"start_error\":null"), "{status}");
}

#[test]
fn only_a_file_holding_the_running_settings_may_be_restarted_into() {
    let file = ConfigFile::new("cache_size = 4096\n");
    let runtime = Config::from_toml_str("cache_size = 4096\n").unwrap();
    assert_eq!(file_runs(None, &runtime), Ok(()));
    assert_eq!(file_runs(Some(&file.path), &runtime), Ok(()));

    file.write("# comment\ncache_size = 4096\n");
    assert_eq!(
        file_runs(Some(&file.path), &runtime),
        Ok(()),
        "같은 설정을 다르게 적은 파일은 그대로 다시 시작할 수 있습니다"
    );

    file.write("cache_size = 8192\n");
    let error = file_runs(Some(&file.path), &runtime).unwrap_err();
    assert!(error.contains("(cache_size)"), "{error}");

    file.write("cache_size = [broken");
    assert!(file_runs(Some(&file.path), &runtime).is_err());
}
