use crate::metrics::testing::{ask, logged_names, store_dir, stored, with_store};
use crate::metrics::{channel, Action, PersistOpts, RecorderOpts};

fn names_from(first_id: u64, list: &[&str]) -> Vec<(u64, String)> {
    list.iter()
        .zip(first_id..)
        .map(|(name, id)| (id, format!("{name}.")))
        .collect()
}

#[test]
/// Logged queries go to disk; a restart reloads the newest and continues the IDs.
fn logged_queries_are_kept_on_disk_across_restarts() {
    let dir = store_dir("restart");
    let (recorder, stats) = channel(64, 2, 0, RecorderOpts::default(), with_store(&dir));
    for name in ["a.example", "b.example", "c.example"] {
        ask(&recorder, name, Action::Resolved, true);
    }
    ask(&recorder, "unlogged.example", Action::Resolved, false);
    recorder.save_now().unwrap();
    assert_eq!(
        stored(&stats),
        names_from(1, &["a.example", "b.example", "c.example"])
    );
    drop((recorder, stats));

    let (recorder, stats) = channel(64, 2, 0, RecorderOpts::default(), with_store(&dir));
    assert_eq!(
        logged_names(&stats),
        names_from(2, &["b.example", "c.example"]),
        "재시작 뒤 최근 로그를 디스크에서 읽어야 한다"
    );
    ask(&recorder, "d.example", Action::Resolved, true);
    recorder.save_now().unwrap();
    assert_eq!(
        stored(&stats),
        names_from(1, &["a.example", "b.example", "c.example", "d.example"])
    );
    drop((recorder, stats));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
/// A handoff writes the store without ID gaps or duplicates, also when the successor logs more
/// before it opens the store than its ring keeps, or the predecessor logs after exporting.
fn the_store_passes_to_the_successor_without_gaps_or_repeats() {
    let dir = store_dir("handoff");
    let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), with_store(&dir));
    ask(&old, "before1.example", Action::Resolved, true);
    ask(&old, "before2.example", Action::Resolved, true);
    let (new, new_stats) = channel(64, 2, 0, RecorderOpts::default(), PersistOpts::default());
    new_stats.hold_for_store();
    for name in ["during1.example", "during2.example", "during3.example"] {
        ask(&new, name, Action::Resolved, true);
    }

    let carried = old.export_state(usize::MAX).unwrap();
    // Numbered like the successor's first record, so the store must not take it.
    ask(&old, "late.example", Action::Resolved, true);
    old.save_now().unwrap();
    old_stats
        .reconfigure_persist(PersistOpts::default())
        .unwrap();
    drop((old, old_stats));
    new.merge_state(&carried, &with_store(&dir)).unwrap();
    new_stats.reconfigure_persist(with_store(&dir)).unwrap();
    ask(&new, "after.example", Action::Resolved, true);
    new.save_now().unwrap();
    assert_eq!(
        stored(&new_stats),
        names_from(
            1,
            &[
                "before1.example",
                "before2.example",
                "during1.example",
                "during2.example",
                "during3.example",
                "after.example"
            ]
        )
    );
    drop((new, new_stats));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
/// An unusable store is an error only when its directory was set explicitly.
fn an_unusable_store_fails_only_when_required() {
    let dir = store_dir("unusable");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("querylog"), b"not a directory").unwrap();
    let mut opts = with_store(&dir);

    let (_recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), opts.clone());
    assert!(
        stats.flush_persisted().is_err(),
        "지정한 저장소를 열지 못했는데 시작 점검이 통과했다"
    );
    let (_other, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
    assert!(stats.reconfigure_persist(opts.clone()).is_err());
    assert!(stats.persist_opts().querylog_store.is_none());
    opts.querylog_store.as_mut().unwrap().optional = true;
    stats.reconfigure_persist(opts).unwrap();
    stats.flush_persisted().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
