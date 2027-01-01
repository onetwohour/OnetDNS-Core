use super::*;

use onetdns_core::test_scratch::ScratchDir;

#[test]
fn a_key_is_made_once_and_a_damaged_file_is_never_replaced() {
    let dir = ScratchDir::new();
    let (config_path, path) = (dir.join("config.toml"), dir.join("example.key"));
    let load = || load_or_create(Some(&config_path), "example.key", "Example");
    let first = load().unwrap();
    assert_eq!(load().unwrap(), first);
    let saved = Zeroizing::new(std::fs::read_to_string(&path).unwrap());
    assert_eq!(onetdns_core::from_hex(&saved).unwrap(), *first);
    for damaged in ["", "not hex", &saved[2..], &format!("{}00", *saved)] {
        std::fs::write(&path, damaged).unwrap();
        let error = load().unwrap_err();
        assert!(
            error.starts_with("Example key file is corrupted"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
    }
    let error = load_or_create(None, "example.key", "Example").unwrap_err();
    assert!(
        error.contains("no configuration file path to store the Example key"),
        "{error}"
    );
}
