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
            let pieces = |runs: &[Run]| -> Vec<Vec<Box<[u8]>>> {
                runs.iter().map(|run| run.pieces().to_vec()).collect()
            };
            format!(
                "{:?} {:?} {:?}",
                encode_slot_bytes(slot),
                pieces(&set.exact),
                pieces(&set.domains)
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
    let mut bytes = Vec::new();
    let mut write = |more: &[u8]| bytes.extend_from_slice(more);
    encode_slot(&mut Encoder::new(&mut write), slot).unwrap();
    bytes
}

#[test]
fn parsed_list_roundtrips_names_slots_lines_and_report() {
    let list = parsed(PARSED_RULES);
    assert!(list.sets.len() >= 4);
    assert_eq!(list.other_lines.len(), 2);
    let encoded = encode_list(&list, [7; 32]);
    let restored = decode_list(&encoded, [7; 32]).unwrap();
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
fn a_sealed_list_of_names_out_of_order_is_rejected() {
    let mut list = parsed("||a.example^\n||b.example^\n");
    let (_, set) = &mut list.sets[0];
    let mut runs = set.domains[0].pieces().to_vec();
    assert_eq!(*runs[0], *b"\0\x09elpmaxe.a\x08\x01b");
    for (last, whole) in [(b'c', true), (b'a', false)] {
        *runs[0].last_mut().unwrap() = last;
        let sealed = reseal(&body_of(&[Kind::Block], &[runs.clone()]), [1; 32]);
        assert_eq!(decode_list(&sealed, [1; 32]).is_ok(), whole);
    }
}

#[test]
fn a_sealed_list_of_sets_out_of_order_is_rejected() {
    for (kinds, whole) in [
        ([Kind::Block, Kind::Allow], true),
        ([Kind::Allow, Kind::Block], false),
        ([Kind::Block, Kind::Block], false),
    ] {
        let sealed = reseal(&body_of(&kinds, &[]), [1; 32]);
        assert_eq!(decode_list(&sealed, [1; 32]).is_ok(), whole);
    }
}

#[test]
fn a_sealed_list_with_bytes_left_over_is_rejected() {
    let whole = body_of(&[Kind::Block], &[]);
    assert!(decode_list(&reseal(&whole, [1; 32]), [1; 32]).is_ok());
    let longer = [&whole[..], &[0]].concat();
    assert!(decode_list(&reseal(&longer, [1; 32]), [1; 32]).is_err());
}

fn body_of(kinds: &[Kind], domains: &[Vec<Box<[u8]>>]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut write = |more: &[u8]| body.extend_from_slice(more);
    let mut w = Encoder::new(&mut write);
    encode_report(&mut w, &Default::default()).unwrap();
    encode_strings(&mut w, &[]).unwrap();
    w.len(kinds.len()).unwrap();
    for &kind in kinds {
        encode_slot(&mut w, &Slot::Plain(kind)).unwrap();
        encode_runs(&mut w, &[]).unwrap();
        encode_vec(&mut w, domains, |w, run| {
            encode_vec(w, run, |w, piece| w.blob(piece))
        })
        .unwrap();
    }
    body
}

fn reseal(body: &[u8], key: [u8; 32]) -> Vec<u8> {
    let digest = Sha256::digest(body).into();
    let header = seal(LIST_MAGIC, LIST_LAYOUT, key, body.len(), digest);
    [&header, body].concat()
}

#[test]
fn parsed_list_decoder_never_panics_on_resealed_mutations() {
    let key = [0x44; 32];
    let seed = encode_list(&parsed(PARSED_RULES), key);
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
        if let Ok(restored) = decode_list(&reseal(&body, key), key) {
            accepted += 1;
            for (_, set) in restored.sets {
                for run in set.exact.into_iter().chain(set.domains) {
                    assert!(Run::checked(run.pieces().to_vec()).is_some());
                }
            }
        }
    }
    assert!(accepted > 0, "{accepted} of the mutations decoded");
}
