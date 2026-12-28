//! Whether the config file holds the settings that run.

use std::ops::Deref;
use std::sync::{Mutex, MutexGuard};

use onetdns_config::Config;
use onetdns_control::SavedConfig;
use onetdns_core::{MutexExt, SecretString};

use super::{
    conditional_hot_reload_keys, config_changed_keys, normalize_config_for_comparison,
    service_restart_keys,
};
use crate::generation::StartFailureSlot;

/// The config text as a request that does not edit it holds it. Such requests take turns for as
/// long as they hold the text: each also holds the config it builds from the text, which its
/// request memory does not count and nothing bounds, so one at a time keeps that to one config's
/// worth however many arrive at once. Edits take the config write lock instead, so a run of reads
/// cannot hold them up.
pub(crate) struct SavedText {
    text: SecretString,
    _turn: MutexGuard<'static, ()>,
}

impl SavedText {
    fn turn() -> MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        TURN.lock_recover()
    }

    /// Reads the file at `path` once the requests before have let their text go.
    pub(crate) fn read(path: &std::path::Path) -> Result<Self, String> {
        let turn = Self::turn();
        let text = Config::read_text(path).map_err(|error| error.to_string())?;
        Ok(Self {
            text: SecretString::from(text),
            _turn: turn,
        })
    }

    /// `text`, for a server that started without a config file.
    pub(crate) fn started(text: SecretString) -> Self {
        let turn = Self::turn();
        Self { text, _turn: turn }
    }
}

impl Deref for SavedText {
    type Target = SecretString;

    fn deref(&self) -> &SecretString {
        &self.text
    }
}

/// The config as written in the file, tagged with the text it was read from.
pub(crate) fn saved_config(path: Option<&std::path::Path>, runtime: &Config) -> SavedConfig {
    let Some(path) = path else {
        return SavedConfig {
            json: runtime.effective_json(),
            etag: None,
        };
    };
    let invalid = |error: &str| {
        format!(
            "{{\"_valid\":false,\"_source\":\"disk\",\"_error\":{}}}",
            onetdns_core::json::escape(error)
        )
    };
    match SavedText::read(path) {
        Ok(text) => SavedConfig {
            json: Config::from_toml_str(&text).map_or_else(
                |error| invalid(&error.to_string()),
                |config| config.effective_json(),
            ),
            etag: Some(onetdns_control::config_etag(&text)),
        },
        Err(error) => SavedConfig {
            json: invalid(&error),
            etag: None,
        },
    }
}

/// The tag `saved_config` gives the file as it is now.
pub(crate) fn saved_config_etag(path: Option<&std::path::Path>) -> Option<String> {
    let text = SavedText::read(path?).ok()?;
    Some(onetdns_control::config_etag(&text))
}

/// Keys applying the file would change, and those among them that restart the service. Normalized
/// like the file-apply path and judged by `service_restart_keys`, so what the dashboard asks before
/// applying matches the actual result.
fn config_changed_keys_for_status(
    runtime: &Config,
    desired: &Config,
) -> (Vec<String>, Vec<String>) {
    let desired = normalize_config_for_comparison(runtime, desired);
    let changed = config_changed_keys(runtime, &desired);
    let restart = service_restart_keys(runtime, &desired, &changed);
    (changed, restart)
}

fn pending(text: &str, runtime: &Config) -> Result<(Vec<String>, Vec<String>), String> {
    let desired = Config::from_toml_str(text).map_err(|error| error.to_string())?;
    Ok(config_changed_keys_for_status(runtime, &desired))
}

/// Whether the file and the running config diverge, plus the keys that could restart under the
/// current config. The dashboard polls this. The key classification depends on the current config,
/// client routes for example, so it travels here to follow config changes made after the page
/// opened. `etag` is the tag of the file, as its `ETag` header has it. `start_error` is why the
/// file as it is now did not start. `failed` is locked only to compare texts, since a generation
/// becoming ready waits for it.
pub(crate) fn config_status_json(
    path: Option<&std::path::Path>,
    runtime: &Config,
    failed: &StartFailureSlot,
) -> String {
    use onetdns_core::json::escape;
    let list = |keys: &[String]| keys.iter().map(|key| escape(key)).collect::<Vec<_>>();
    let conditional: Vec<String> = conditional_hot_reload_keys(runtime)
        .into_iter()
        .map(escape)
        .collect();
    let mut start_error = "null".to_string();
    let mut etag = "null".to_string();
    let (source, outcome) = match path {
        None => ("runtime", Ok((Vec::new(), Vec::new()))),
        Some(path) => (
            "disk",
            SavedText::read(path).and_then(|text| {
                etag = escape(&format!("\"{}\"", onetdns_control::config_etag(&text)));
                if let Some(failure) = failed.lock_recover().as_ref() {
                    if failure.text == *text {
                        start_error = escape(&failure.error);
                    }
                }
                pending(&text, runtime)
            }),
        ),
    };
    match outcome {
        Ok((changed, restart)) => format!(
            "{{\"in_sync\":{},\"source\":\"{source}\",\"etag\":{etag},\"changed_keys\":[{}],\"service_restart\":[{}],\"restart_required\":{},\"conditional_hot_reload_keys\":[{}],\"start_error\":{start_error}}}",
            changed.is_empty(),
            list(&changed).join(","),
            list(&restart).join(","),
            !restart.is_empty(),
            conditional.join(",")
        ),
        Err(error) => format!(
            "{{\"in_sync\":false,\"source\":\"{source}\",\"etag\":{etag},\"error\":{},\"changed_keys\":[],\"service_restart\":[],\"restart_required\":false,\"conditional_hot_reload_keys\":[{}],\"start_error\":null}}",
            escape(&error),
            conditional.join(",")
        ),
    }
}

/// Refuses unless the config file holds the settings that run. Restarting into another version
/// starts from the file, and a file that never ran here can keep that version from starting: it
/// would then be blamed and reverted, and the reverted one would fail on the same file.
pub(crate) fn file_runs(path: Option<&std::path::Path>, runtime: &Config) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let (changed, _) = SavedText::read(path)
        .and_then(|text| pending(&text, runtime))
        .map_err(|error| {
            format!("Fix the configuration file before restarting into another version: {error}")
        })?;
    if changed.is_empty() {
        return Ok(());
    }
    Err(format!(
        "Apply or undo the configuration file's changes ({}) before restarting into another version; the new process starts from the file",
        changed.join(", ")
    ))
}

#[cfg(test)]
mod tests {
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

        let status = config_status_json(Some(&file.path), &runtime, &failed);
        assert!(status.contains("\"in_sync\":true"), "{status}");

        file.write("upstreams = [\"1.1.1.1\"]\ncache_size = 8192\n");
        let status = config_status_json(Some(&file.path), &runtime, &failed);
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
        let status = config_status_json(Some(&file.path), &runtime, &failed);
        assert!(status.contains("\"in_sync\":false"), "{status}");
        assert!(status.contains("error"), "{status}");
    }

    #[test]
    /// The dashboard compares it with the `ETag` header of the settings it read.
    fn config_status_carries_the_tag_of_the_file() {
        let file = ConfigFile::new("");
        let runtime = Config::from_toml_str("").unwrap();
        let status = |path| config_status_json(path, &runtime, &StartFailureSlot::default());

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

        let status = config_status_json(Some(&file.path), &runtime, &slot);
        assert!(
            status.contains("\"start_error\":\"could not bind 127.0.0.1:53\""),
            "{status}"
        );

        file.write("cache_size = 2048\n");
        let status = config_status_json(Some(&file.path), &runtime, &slot);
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
}
