use super::*;

fn source_of(table: &DomainTable, key: &str) -> Option<u32> {
    let found = table.find(key)?;
    assert_eq!((found.key, table.name(found.index)), (key, key));
    Some(found.source)
}

#[test]
fn arena_limit_refuses_instead_of_truncating_the_offset() {
    assert!(arena_fits(0, 10, 0));
    assert!(arena_fits(u32::MAX as usize - 10, 10, 5));
    assert!(!arena_fits(u32::MAX as usize - 10, 11, 5));
    assert!(!arena_fits(u32::MAX as usize, 1, 5));
    assert!(!arena_fits(usize::MAX, 1, 5));
    assert!(arena_fits(0, 1, NONE as usize - 1));
    assert!(!arena_fits(0, 1, NONE as usize));
}

#[test]
fn insert_is_first_wins_and_lookup_returns_the_stored_key() {
    let mut table = DomainTable::default();
    assert!(table.insert_if_absent("ads.example", 1));
    assert!(!table.insert_if_absent("ads.example", 2));
    assert_eq!(source_of(&table, "ads.example"), Some(1));
    assert_eq!(source_of(&table, "other.example"), None);
    assert_eq!(table.len(), 1);
}

#[test]
fn remove_unlinks_without_disturbing_bucket_mates() {
    let mut table = DomainTable::default();
    for index in 0..2000u32 {
        assert!(table.insert_if_absent(&format!("n{index}.example"), index));
    }
    assert_eq!(table.len(), 2000);
    for index in (0..2000u32).step_by(3) {
        assert!(table.remove(&format!("n{index}.example")));
        assert!(!table.remove(&format!("n{index}.example")));
    }
    let expected = 2000 - (0..2000).step_by(3).count();
    assert_eq!(table.len(), expected);
    assert_eq!(table.iter().count(), expected);
    for index in 0..2000u32 {
        let key = format!("n{index}.example");
        let found = source_of(&table, &key);
        if index % 3 == 0 {
            assert_eq!(found, None, "{key}");
        } else {
            assert_eq!(found, Some(index), "{key}");
        }
    }
}

#[test]
fn reinsert_after_remove_takes_a_fresh_slot() {
    let mut table = DomainTable::default();
    table.insert_if_absent("a.example", 1);
    table.remove("a.example");
    assert!(table.insert_if_absent("a.example", 7));
    assert_eq!(source_of(&table, "a.example"), Some(7));
    assert_eq!(table.len(), 1);
}

#[test]
fn growth_preserves_every_entry() {
    let mut table = DomainTable::default();
    for index in 0..5000u32 {
        table.insert_if_absent(&format!("x{index}.test"), index);
    }
    assert_eq!(table.len(), 5000);
    for index in 0..5000u32 {
        let key = format!("x{index}.test");
        assert_eq!(source_of(&table, &key), Some(index));
    }
}

#[test]
fn into_sorted_skips_removed_entries_and_follows_the_given_order() {
    let mut table = DomainTable::default();
    for (index, key) in ["c.test", "a.test", "b.test"].iter().enumerate() {
        table.insert_if_absent(key, index as u32);
    }
    table.remove("b.test");
    let sorted = table.into_sorted(|left, right| left.cmp(right));
    assert_eq!(sorted.len(), 2);
    let pairs: Vec<(&str, u32)> = sorted.iter().collect();
    assert_eq!(pairs, [("a.test", 1), ("c.test", 0)]);
}
