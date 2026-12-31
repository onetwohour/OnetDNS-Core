use super::*;
use crate::compact::testing::{compact, rebuild_table};
use crate::table::DomainTable;

type DomainMap = std::collections::HashMap<Box<str>, u32>;

fn table_from_reference(reference: &DomainMap) -> DomainTable {
    let mut table = DomainTable::default();
    for (domain, source) in reference {
        table.insert_if_absent(domain, *source);
    }
    table
}

#[test]
fn exact_and_longest_suffix_return_the_original_value() {
    let map = compact(&[
        ("example.com", 1),
        ("ads.example.com", 2),
        ("ample.com", 3),
        ("한글.example", 4),
    ]);

    let exact = map.lookup_exact("ads.example.com").expect("exact");
    assert_eq!(
        (exact.key, map.source(exact.index)),
        ("ads.example.com", Some(2))
    );
    assert!(map.lookup_exact("deep.ads.example.com").is_none());

    let suffix = map
        .lookup_suffix("deep.ads.example.com")
        .expect("longest suffix");
    assert_eq!(
        (suffix.key, map.source(suffix.index)),
        ("ads.example.com", Some(2))
    );
    assert_eq!(
        map.lookup_suffix("한글.example")
            .and_then(|item| map.source(item.index)),
        Some(4)
    );
}

#[test]
fn matches_borrow_the_query_instead_of_retaining_domain_text() {
    let map = compact(&[("ads.example.com", 2)]);
    let query = String::from("deep.ads.example.com");
    let found = map.lookup_suffix(&query).expect("suffix");
    assert_eq!(found.key, "ads.example.com");
    let query_start = query.as_ptr() as usize;
    let query_end = query_start + query.len();
    let found_start = found.key.as_ptr() as usize;
    assert!(found_start >= query_start && found_start < query_end);
    assert_eq!(
        map.storage_bytes(),
        map.states.len()
            + map.tail_bytes.len()
            + map.prefilter.storage_bytes()
            + map.sources.storage_bytes(),
        "compact map에는 도메인 문자열이나 offset 배열을 상주시키지 않는다"
    );
}

#[test]
fn suffix_match_requires_a_dns_label_boundary() {
    let map = compact(&[("example.com", 1), ("ample.net", 2)]);
    assert!(map.lookup_suffix("notexample.com").is_none());
    assert!(map.lookup_suffix("sample.net").is_none());
    assert!(map.lookup_suffix("x.example.com").is_some());
}

#[test]
fn output_rank_indexes_every_sorted_entry() {
    let parents = (0..97).map(|index| (format!("tenant{index}.example"), index));
    let children =
        (0..10_000).map(|index| (format!("ad{index}.tenant{}.example", index % 97), index));
    let entries: Vec<(String, u32)> = parents.chain(children).collect();
    let map = compact(
        &entries
            .iter()
            .map(|(domain, source)| (domain.as_str(), *source))
            .collect::<Vec<_>>(),
    );
    for (domain, source) in &entries {
        let found = map.lookup_exact(domain).expect("모든 key 검색");
        assert_eq!(map.source(found.index), Some(*source));
        assert_eq!(found.key, domain);
        assert_eq!(map.name(found.index).as_ref(), Some(domain));
    }
    assert_eq!(map.name(entries.len()), None);
}

#[test]
#[expect(clippy::too_many_lines)]
fn randomized_suffix_queries_match_naive_longest_suffix() {
    let mut seed = 0x4f4e_4554_444e_5355u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let tlds = ["com", "net", "test", "example", "한국", "co.kr"];
    let label = |next: &mut dyn FnMut() -> u64| {
        let value = next();
        match value % 8 {
            0 => "한글".to_string(),
            1 => format!("x{}-{}", value % 97, (value >> 8) % 13),
            2 => format!("{}", value % 3),
            _ => {
                let len = 1 + (value % 9) as usize;
                let mut bits = next();
                let mut out = String::with_capacity(len);
                for _ in 0..len {
                    out.push((b'a' + (bits % 26) as u8) as char);
                    bits /= 26;
                    if bits == 0 {
                        bits = next();
                    }
                }
                out
            }
        }
    };

    let mut reference = DomainMap::new();
    let mut domains = Vec::new();
    let mut source = 0u32;
    while source < 1200 {
        let depth = 1 + (next() % 5) as usize;
        let mut parts = Vec::with_capacity(depth + 1);
        for _ in 0..depth {
            parts.push(label(&mut next));
        }
        parts.push(tlds[(next() % tlds.len() as u64) as usize].to_string());

        let cuts = if next() % 3 == 0 { 3 } else { 1 };
        for cut in 0..cuts.min(parts.len()) {
            let domain = parts[cut..].join(".");
            if reference.contains_key(domain.as_str()) {
                continue;
            }
            reference.insert(domain.clone().into(), source);
            domains.push(domain);
            source += 1;
        }
    }
    let built =
        CompactDomainMap::try_from_table(table_from_reference(&reference)).expect("compact");
    assert!(
        !built.prefilter.blocks.is_empty(),
        "이 크기에는 사전 필터가 붙어야 합니다"
    );
    let mut encoded = Vec::new();
    built.encode_into(&mut encoded).expect("encode");
    let compact = CompactDomainMap::decode_from(&mut encoded.as_slice()).expect("decode");
    assert!(
        !compact.prefilter.blocks.is_empty(),
        "디코딩한 맵에도 사전 필터가 붙어야 합니다"
    );

    for (domain, expected) in &reference {
        let found = compact
            .lookup_exact(domain)
            .expect("등록한 이름은 정확 일치");
        assert_eq!(found.key, domain.as_ref());
        assert_eq!(compact.source(found.index), Some(*expected));
    }

    for index in 0..8000usize {
        let selected = domains[next() as usize % domains.len()].clone();
        let query = match index % 8 {
            0 => selected,
            1 => format!("deep.sub.{selected}"),
            2 => format!("not{selected}"),
            3 => format!("random{}.unrelated.example", next()),
            4 => format!("{}.{selected}", label(&mut next)),

            5 => selected
                .split_once('.')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or(selected),
            6 => format!("{selected}.{}", label(&mut next)),
            _ => format!(".{selected}"),
        };
        let expected = reference
            .iter()
            .filter(|(domain, _)| {
                let domain: &str = domain;
                query == domain
                    || query
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            .max_by_key(|(domain, _)| domain.len())
            .map(|(domain, source)| (&**domain, *source));
        let actual = compact
            .lookup_suffix(&query)
            .map(|found| (found.key, compact.source(found.index).unwrap()));
        assert_eq!(actual, expected, "suffix query={query}");

        let expected_exact = reference
            .get_key_value(query.as_str())
            .map(|(domain, source)| (&**domain, *source));
        let actual_exact = compact
            .lookup_exact(&query)
            .map(|found| (found.key, compact.source(found.index).unwrap()));
        assert_eq!(actual_exact, expected_exact, "exact query={query}");
    }
}

#[test]
fn empty_map_is_queryable_without_special_allocation() {
    let map = CompactDomainMap::try_from_table(DomainTable::default()).expect("empty");
    assert_eq!((map.len(), map.name(0)), (0, None));
    assert_eq!(map.storage_bytes(), 0);
    assert!(map.lookup_exact("example.com").is_none());
    assert!(map.lookup_suffix("example.com").is_none());
}

#[test]
fn pathological_key_length_does_not_use_the_call_stack() {
    let key = "a".repeat(100_000);
    let map = compact(&[(&key, 7)]);
    assert_eq!(
        map.lookup_exact(&key)
            .and_then(|found| map.source(found.index)),
        Some(7)
    );
    let rebuilt = rebuild_table(&map).expect("긴 키도 힙 순회로 복원");
    assert_eq!(rebuilt.find(&key).map(|found| found.source), Some(7));
}
