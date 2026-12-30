use super::*;
use sha2::{Digest, Sha256};

use crate::cache::compiled::MAGIC;

const PARSED_RULES: &str = "\
||ads.example^
||tracker.ads.example^
0.0.0.0 é.example ©.example
||typed.example^$dnstype=AAAA
||except.example^$dnstype=~A
@@||allowed.example^
||rewrite.example^$dnsrewrite=192.0.2.1
||cancel.example^$badfilter
||weird.example^$app=org.example
";

fn parsed(text: &str) -> ParsedList {
    ParsedList::parse(false, usize::MAX, |on_line| {
        text.lines().for_each(on_line);
        Ok(())
    })
    .unwrap()
    .unwrap()
}

fn encode_list(list: &ParsedList, key: [u8; 32]) -> Vec<u8> {
    let mut file = std::io::Cursor::new(Vec::new());
    write_parsed_list(list, key, &mut file).unwrap();
    file.into_inner()
}

fn decode_list(encoded: &[u8], key: [u8; 32]) -> Result<ParsedList, CacheError> {
    read_parsed_list(&mut std::io::Cursor::new(encoded), key)
}

fn describe_list(list: &ParsedList) -> String {
    let sets: Vec<String> = list
        .sets
        .iter()
        .map(|(slot, set)| {
            let names = |run: &KeyRun| run.names().map(str::to_owned).collect::<Vec<_>>();
            format!(
                "{:?} {:?} {:?}",
                encode_slot_bytes(slot),
                names(&set.exact),
                names(&set.suffix)
            )
        })
        .collect();
    format!(
        "{sets:?} {:?} {}",
        list.other_lines,
        crate::engine::FilterLoadReport::to_json(&list.report)
    )
}

fn encode_slot_bytes(slot: &Slot) -> Vec<u8> {
    let mut w = Encoder::default();
    encode_slot(&mut w, slot).unwrap();
    w.bytes
}

#[test]
fn parsed_list_roundtrips_names_slots_lines_and_report() {
    let list = parsed(PARSED_RULES);
    assert!(list.sets.len() >= 4);
    assert_eq!(list.other_lines.len(), 2);
    let encoded = encode_list(&list, [7; 32]);
    let restored = decode_list(&encoded, [7; 32]).unwrap();
    assert!(matches!(restored.sets[0].1.suffix, KeyRun::Stored { .. }));
    assert_eq!(describe_list(&restored), describe_list(&list));
}

#[test]
fn parsed_list_rejects_wrong_key_truncation_and_every_single_byte_corruption() {
    let encoded = encode_list(&parsed(PARSED_RULES), [7; 32]);
    assert!(decode_list(&encoded, [8; 32]).is_err());
    let mut engine_magic = encoded.clone();
    engine_magic[..8].copy_from_slice(MAGIC);
    assert!(decode_list(&engine_magic, [7; 32]).is_err());
    for end in 0..encoded.len() {
        assert!(decode_list(&encoded[..end], [7; 32]).is_err());
    }
    for index in 0..encoded.len() {
        let mut damaged = encoded.clone();
        damaged[index] ^= 0x5a;
        assert!(decode_list(&damaged, [7; 32]).is_err());
    }
}

#[test]
fn names_that_grow_past_the_room_left_for_them_are_rejected() {
    let list = parsed("||ads.example^\n||tracker.ads.example^\n");
    let (_, set) = &list.sets[0];
    let mut w = Encoder::default();
    encode_names(&mut w, &set.suffix).unwrap();
    let names: usize = set.suffix.names().map(str::len).sum();
    let left = |mut room: usize| {
        decode_names(&mut Decoder::new(w.bytes.as_slice()), &mut room).map(|_| room)
    };
    assert_eq!(left(names + 3).ok(), Some(3));
    assert!(left(names - 1).is_err());
}

#[test]
/// The automaton builder trusts its input order, so a sealed file must not get past it.
fn sealed_parsed_list_with_names_out_of_order_is_rejected() {
    let mut list = parsed("||b.example^\n||a.example^\n");
    let (_, set) = &mut list.sets[0];
    let mut names: Vec<String> = set.suffix.names().map(str::to_owned).collect();
    names.reverse();
    let mut joined = String::new();
    let mut offsets = vec![0];
    for name in &names {
        joined.push_str(name);
        offsets.push(joined.len() as u32);
    }
    set.suffix = KeyRun::Stored {
        names: joined,
        offsets,
    };
    let encoded = encode_list(&list, [1; 32]);
    assert!(decode_list(&encoded, [1; 32]).is_err());
}

#[test]
fn parsed_list_decoder_never_panics_on_resealed_mutations() {
    let key = [0x44; 32];
    let seed = encode_list(&parsed(PARSED_RULES), key);
    let reseal = |body: &[u8]| -> Vec<u8> {
        let mut out = seal(
            LIST_MAGIC,
            LIST_LAYOUT,
            key,
            body.len(),
            Sha256::digest(body).into(),
        )
        .to_vec();
        out.extend_from_slice(body);
        out
    };
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut accepted = 0u64;
    for _ in 0..2000 {
        let mut body = seed[HEADER_BYTES..].to_vec();
        let index = (next() % body.len() as u64) as usize;
        match next() % 10 {
            0..=4 => body[index] = (next() & 0xff) as u8,
            5..=7 => body[index] ^= 1 << (next() % 8),
            8 => body.insert(index, (next() & 0xff) as u8),
            _ => body.truncate(index),
        }
        if let Ok(restored) = decode_list(&reseal(&body), key) {
            accepted += 1;
            for (_, set) in &restored.sets {
                for run in [&set.exact, &set.suffix] {
                    let names: Vec<&str> = run.names().collect();
                    assert!(names
                        .windows(2)
                        .all(|pair| crate::compact::reverse_cmp(pair[0], pair[1]).is_lt()));
                }
            }
        }
    }
    assert!(accepted > 0, "{accepted} of the mutations decoded");
}
