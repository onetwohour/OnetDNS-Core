use super::*;
use crate::compact::codec::MAP_HEADER_BYTES;
use crate::compact::testing::compact;
use crate::compact::CompactDomainMap;

fn source_payload_start(map: &CompactDomainMap) -> usize {
    MAP_HEADER_BYTES + map.states.len() + map.tail_bytes.len()
}

#[test]
fn uniform_sources_use_constant_storage_and_one_wire_value() {
    let map = compact(&[
        ("one.example", 17),
        ("two.example", 17),
        ("three.example", 17),
    ]);
    assert!(matches!(
        &map.sources,
        SourceTable::Uniform { value: 17, len: 3 }
    ));
    assert_eq!(map.sources.storage_bytes(), 0);

    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).unwrap();
    let source_start = source_payload_start(&map);
    assert_eq!(encoded[MAP_HEADER_BYTES - 1], 1, "uniform source tag");
    assert_eq!(&encoded[source_start..source_start + 4], &[17, 0, 0, 0]);
    assert_eq!(encoded.len(), source_start + 4);
    let mut input = encoded.as_slice();
    let decoded = CompactDomainMap::decode_from(&mut input).unwrap();
    assert!(input.is_empty());
    assert!(matches!(
        &decoded.sources,
        SourceTable::Uniform { value: 17, len: 3 }
    ));
    for domain in ["one.example", "two.example", "three.example"] {
        assert_eq!(
            decoded
                .lookup_exact(domain)
                .and_then(|found| decoded.source(found.index)),
            Some(17)
        );
    }
}

#[test]
fn small_mixed_sources_use_one_byte_entries_and_preserve_no_source() {
    let map = compact(&[
        ("one.example", 1),
        ("two.example", 2),
        ("none.example", u32::MAX),
    ]);
    assert!(matches!(map.sources, SourceTable::U8(_)));
    assert_eq!(map.sources.storage_bytes(), 3);
    assert_eq!(
        map.lookup_exact("none.example")
            .and_then(|found| map.source(found.index)),
        Some(u32::MAX)
    );
    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).unwrap();
    let expected = match &map.sources {
        SourceTable::U8(values) => values.as_ref(),
        _ => unreachable!(),
    };
    let source_start = source_payload_start(&map);
    assert_eq!(encoded[MAP_HEADER_BYTES - 1], 2, "u8 source tag");
    assert_eq!(
        &encoded[source_start..source_start + expected.len()],
        expected
    );
    assert_eq!(encoded.len(), source_start + expected.len());
    let decoded = CompactDomainMap::decode_from(&mut encoded.as_slice()).unwrap();
    assert!(matches!(decoded.sources, SourceTable::U8(_)));
    assert_eq!(
        decoded
            .lookup_exact("none.example")
            .and_then(|found| decoded.source(found.index)),
        Some(u32::MAX)
    );
}

#[test]
fn medium_sources_use_two_byte_entries() {
    let map = compact(&[("one.example", 255), ("two.example", 65_534)]);
    assert!(matches!(map.sources, SourceTable::U16(_)));
    assert_eq!(map.sources.storage_bytes(), 2 * size_of::<u16>());
    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).unwrap();
    let expected = match &map.sources {
        SourceTable::U16(values) => values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect::<Vec<_>>(),
        _ => unreachable!(),
    };
    let source_start = source_payload_start(&map);
    assert_eq!(encoded[MAP_HEADER_BYTES - 1], 3, "u16 source tag");
    assert_eq!(
        &encoded[source_start..source_start + expected.len()],
        &expected
    );
    assert_eq!(encoded.len(), source_start + expected.len());
    let decoded = CompactDomainMap::decode_from(&mut encoded.as_slice()).unwrap();
    assert!(matches!(decoded.sources, SourceTable::U16(_)));
    assert_eq!(
        decoded
            .lookup_exact("two.example")
            .and_then(|found| decoded.source(found.index)),
        Some(65_534)
    );
}

#[test]
/// Narrowing would turn the value into the none marker.
fn source_value_that_conflicts_with_the_u16_sentinel_remains_dense() {
    let map = compact(&[("one.example", 65_535), ("two.example", u32::MAX)]);
    assert!(matches!(map.sources, SourceTable::Dense(_)));
    assert_eq!(map.sources.storage_bytes(), 2 * size_of::<u32>());
    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).unwrap();
    let source_start = source_payload_start(&map);
    assert_eq!(encoded[MAP_HEADER_BYTES - 1], 4, "u32 source tag");
    assert_eq!(encoded.len(), source_start + 2 * size_of::<u32>());
    let decoded = CompactDomainMap::decode_from(&mut encoded.as_slice()).unwrap();
    assert!(matches!(decoded.sources, SourceTable::Dense(_)));
}

#[test]
fn source_decoder_rejects_unknown_and_nonminimal_encodings() {
    let mut unknown = &[][..];
    assert!(decode_source_table(&mut unknown, 2, 0xff, "allocation").is_err());

    let mut uniform_u8 = &[7, 7][..];
    assert!(decode_source_table(&mut uniform_u8, 2, SOURCE_U8, "allocation").is_err());

    let mut narrow_u16 = &[1, 0, 2, 0][..];
    assert!(decode_source_table(&mut narrow_u16, 2, SOURCE_U16, "allocation").is_err());

    let mut narrow_u32 = &[1, 0, 0, 0, 2, 0, 0, 0][..];
    assert!(decode_source_table(&mut narrow_u32, 2, SOURCE_U32, "allocation").is_err());
}
