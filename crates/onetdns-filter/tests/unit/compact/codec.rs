use super::*;
use crate::compact::layout::STATE_HEADER_BYTES;
use crate::compact::testing::compact;

impl CompactDomainMap {
    pub(crate) fn encode_into(&self, output: &mut Vec<u8>) -> Result<(), &'static str> {
        let encoded_len = self
            .encoded_len()
            .ok_or("Compact map size computation overflowed")?;
        if encoded_len > MAX_ENCODED_MAP_BYTES {
            return Err("Compact filter map is too large");
        }
        output
            .try_reserve(encoded_len)
            .map_err(|_| "Out of memory storing the compact filter map")?;
        self.encode_chunks(&mut |bytes| output.extend_from_slice(bytes))
    }
}

fn owned_entries(map: &CompactDomainMap) -> Vec<(String, u32)> {
    let mut entries = Vec::with_capacity(map.len());
    map.for_each_entry(|_, key, source| entries.push((key.to_string(), source)))
        .expect("정상 오토마톤 순회");
    entries
}

#[test]
fn binary_roundtrip_preserves_rank_sources_and_suffixes() {
    let map = compact(&[
        ("example.com", 11),
        ("ads.example.com", 12),
        ("한글.example", 13),
        ("", 14),
    ]);
    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).expect("encode");
    encoded.extend_from_slice(b"next-section");

    let mut input = encoded.as_slice();
    let decoded = CompactDomainMap::decode_from(&mut input).expect("decode");
    assert_eq!(input, b"next-section");
    assert_eq!(owned_entries(&decoded), owned_entries(&map));
    assert_eq!(
        decoded
            .lookup_suffix("deep.ads.example.com")
            .map(|found| (found.key, decoded.source(found.index).unwrap())),
        Some(("ads.example.com", 12))
    );

    let mut empty = Vec::new();
    CompactDomainMap::default()
        .encode_into(&mut empty)
        .expect("empty encode");
    assert!(CompactDomainMap::decode_from(&mut empty.as_slice())
        .expect("empty decode")
        .is_empty());
}

#[test]
/// A cycle left in would send verdicts into an infinite loop.
fn binary_decoder_rejects_cycles_and_never_panics_on_corruption() {
    let map = compact(&[("a.example", 1), ("b.example", 2), ("deep.a.example", 3)]);
    let mut encoded = Vec::new();
    map.encode_into(&mut encoded).expect("encode");

    let root_edges = usize::from(encoded[MAP_HEADER_BYTES]);
    let first_target = MAP_HEADER_BYTES + STATE_HEADER_BYTES + root_edges;
    let mut cyclic = encoded.clone();
    cyclic[first_target..first_target + 4].copy_from_slice(&0u32.to_le_bytes());
    assert!(CompactDomainMap::decode_from(&mut cyclic.as_slice()).is_err());

    for index in 0..encoded.len() {
        let mut corrupted = encoded.clone();
        corrupted[index] ^= 0x5a;
        let result = std::panic::catch_unwind(|| {
            let _ = CompactDomainMap::decode_from(&mut corrupted.as_slice());
        });
        assert!(result.is_ok(), "손상 위치 {index}에서 panic");
    }
    for len in 0..encoded.len() {
        let result = std::panic::catch_unwind(|| {
            let _ = CompactDomainMap::decode_from(&mut &encoded[..len]);
        });
        assert!(result.is_ok(), "절단 길이 {len}에서 panic");
    }
}
