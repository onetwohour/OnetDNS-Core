use super::*;
use crate::compact::testing::{rebuild_table, table_of};

#[test]
fn abandoning_compaction_restores_every_entry_with_its_source() {
    let entries = [
        ("ads.example.com", 7u32),
        ("a.example.com", 1),
        ("example.com", 2),
        ("com", 3),
        ("tracker.evil.test", 9),
        ("evil.test", 9),
    ];
    let map = CompactDomainMap::try_from_table(table_of(&entries)).expect("압축 가능");

    let restored = rebuild_table(&map).expect("오토마톤 언어 복원");
    assert_eq!(restored.len(), entries.len(), "항목 수가 보존돼야 한다");
    for (domain, source) in entries {
        assert_eq!(
            restored.get_key_value(domain),
            Some((domain, source)),
            "{domain}이(가) source와 함께 복원돼야 한다"
        );
    }
}

#[test]
fn build_peak_estimate_survives_narrow_usize_width() {
    // A sample from a 40,000-entry wide list. With a 32-bit usize this product saturates, and
    // dividing the saturated value by the sample count gives 131,072, which picks direct.
    const SAMPLE_BYTES: u64 = 5_372_650;
    const ENTRIES: u64 = 40_000;
    const SAMPLE_ENTRIES: u64 = 32 * 1024;
    assert!(
        SAMPLE_BYTES.saturating_mul(ENTRIES) > u64::from(u32::MAX),
        "이 곱이 32비트를 넘어야 회귀가 성립합니다"
    );
    assert!(
        staging_beats_direct(SAMPLE_BYTES, SAMPLE_ENTRIES, ENTRIES, 960_004),
        "넘치는 곱이 포화해 direct로 뒤집히면 안 됩니다"
    );
    // A list whose suffixes overlap well builds a small automaton and must stay direct.
    assert!(!staging_beats_direct(
        79_768,
        SAMPLE_ENTRIES,
        ENTRIES,
        1_331_734
    ));
}

#[test]
fn build_peak_strategy_adapts_to_automaton_density() {
    const COUNT: usize = 40_000;

    let mut structured = DomainTable::default();
    for index in 0..COUNT {
        structured.insert_if_absent(
            &format!("ad{index}.tenant{}.tracking.example", index % 257),
            0,
        );
    }
    let structured = structured.into_sorted(reverse_cmp);
    let structured_bytes = structured.iter().map(|(key, _)| key.len()).sum();
    assert!(!staging_reduces_peak(&structured, structured_bytes));

    let mut wide = DomainTable::default();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..COUNT {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let value = seed;
        // Truncating by width would make 32-bit and 64-bit builds measure different fixtures.
        wide.insert_if_absent(
            &format!(
                "{:016x}.{}",
                value,
                ["com", "net", "org"][(value % 3) as usize]
            ),
            0,
        );
    }
    let wide = wide.into_sorted(reverse_cmp);
    let wide_bytes = wide.iter().map(|(key, _)| key.len()).sum();
    assert!(staging_reduces_peak(&wide, wide_bytes));
}
