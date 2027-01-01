use super::*;
use onetdns_core::test_scratch::ScratchDir;

#[test]
fn an_existing_config_that_cannot_be_used_stops_the_start() {
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let error = settle_auto_config(PathBuf::from("locked.toml"), true, Err(denied))
        .expect_err("must not fall back to defaults")
        .to_string();
    assert!(error.contains("did not start"), "{error}");
    assert!(error.contains("locked.toml"), "{error}");
}

#[test]
fn a_config_that_cannot_be_created_falls_back_to_defaults() {
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let path = settle_auto_config(PathBuf::from("new.toml"), false, Err(denied)).unwrap();
    assert_eq!(path, None);
}

#[test]
fn an_auto_config_is_created_once_and_then_left_as_it_is() {
    let scratch = ScratchDir::new();
    let dir = scratch.join("auto-config");
    let path = dir.join(CONFIG_FILE_NAME);

    assert_eq!(
        open_auto_config(path.clone(), true).unwrap().as_deref(),
        Some(path.as_path())
    );
    let created = std::fs::read(&path).unwrap();
    assert_eq!(
        open_auto_config(path.clone(), true).unwrap().as_deref(),
        Some(path.as_path())
    );
    let reopened = std::fs::read(&path).unwrap();

    assert_eq!(created, reopened);
}

#[test]
fn a_start_without_the_dashboard_reads_the_file_but_creates_none() {
    let scratch = ScratchDir::new();
    let path = scratch.join("auto-config").join(CONFIG_FILE_NAME);
    assert_eq!(open_auto_config(path.clone(), false).unwrap(), None);
    assert!(!path.try_exists().unwrap());
    open_auto_config(path.clone(), true).unwrap();
    assert_eq!(
        open_auto_config(path.clone(), false).unwrap().as_deref(),
        Some(path.as_path())
    );
}
