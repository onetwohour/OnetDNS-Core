use super::*;
use onetdns_core::test_scratch::ScratchDir;

use onetdns_filter::BlockEngine;

use crate::filters::build_filter;
use crate::filters::sources::SourceStore;

#[test]
fn compiled_filter_cache_streams_atomically_and_loads() {
    let scratch = ScratchDir::new();
    let dir = scratch.join("compiled-filter-cache");
    let path = dir.join("filters.bin");
    let fingerprint = [0x5a; 32];
    let mut parts = EngineParts::default();
    parts.block.add_suffix("blocked.example");

    save_compiled_filter_cache(&path, &mut parts, fingerprint);
    let restored = load_compiled_filter_cache(&path, fingerprint).unwrap();
    assert!(restored.block.matches("child.blocked.example"));
    assert!(!restored.block.matches("allowed.example"));
    assert!(load_compiled_filter_cache(&path, [0xa5; 32]).is_none());
}

#[test]
/// A damaged entry is parsed again and replaced, a changed list gets a new entry, and an entry
/// no build uses any more is removed.
fn parsed_lists_are_repaired_and_pruned() {
    let dir = ScratchDir::new();
    let first = dir.join("first.txt");
    let second = dir.join("second.txt");
    std::fs::write(&first, "||first.example^\n||shared.example^\n").unwrap();
    std::fs::write(&second, "||second.example^\n||shared.example^\n").unwrap();
    let config = Config {
        blocklists: vec![first.clone(), second.clone()],
        block_rules: vec!["||user.example^".to_string()],
        ..Config::default()
    };
    let store = SourceStore::offline(&dir.join("cache"));
    let build = || build_filter(&config, &store, &|| false).unwrap().engine;
    let entries = || {
        let mut entries: Vec<(PathBuf, Vec<u8>)> =
            std::fs::read_dir(dir.join("cache").join("parsed-lists"))
                .unwrap()
                .flatten()
                .map(|entry| (entry.path(), std::fs::read(entry.path()).unwrap()))
                .collect();
        entries.sort();
        entries
    };
    let client = onetdns_core::ClientInfo {
        source_ip: "127.0.0.1".parse().unwrap(),
        client_id: None,
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    let source_of = |engine: &BlockEngine, name: &str| {
        onetdns_core::FilterEngine::explain(
            engine,
            &onetdns_proto::Name::from_str(name).unwrap(),
            onetdns_proto::RecordType::A,
            &client,
        )
        .source
        .map(str::to_string)
    };

    build();
    let stored = entries();
    assert_eq!(stored.len(), 2);

    let mut damaged = stored[0].1.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 0x40;
    std::fs::write(&stored[0].0, damaged).unwrap();
    std::fs::remove_file(dir.join("cache").join("compiled-filter.bin")).unwrap();
    let engine = build();
    assert_eq!(entries(), stored);
    assert_eq!(
        source_of(&engine, "shared.example"),
        Some(first.display().to_string())
    );
    assert_eq!(source_of(&engine, "user.example"), None);

    std::fs::write(&second, "||second.example^\n||changed.example^\n").unwrap();
    let engine = build();
    let now = entries();
    assert_eq!(now.len(), 2);
    assert_eq!(now.iter().filter(|entry| stored.contains(entry)).count(), 1);
    assert_eq!(
        source_of(&engine, "changed.example"),
        Some(second.display().to_string())
    );
    assert_eq!(
        source_of(&engine, "shared.example"),
        Some(first.display().to_string())
    );
}
