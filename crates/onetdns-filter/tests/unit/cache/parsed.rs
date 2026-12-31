use super::*;
use onetdns_proto::RecordType;
use sha2::{Digest, Sha256};

use crate::cache::compiled::MAGIC;

const PARSED_RULES: &str = "\
||ads.example^
||tracker.ads.example^
0.0.0.0 é.example ©.example
||typed.example^$dnstype=AAAA
||except.example^$dnstype=~A
@@||allowed.example^
@@||typed.example^$dnstype=MX|TXT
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

fn pieces(runs: &[Run]) -> Vec<Vec<Box<[u8]>>> {
    runs.iter().map(|run| run.pieces().to_vec()).collect()
}

fn describe_list(list: &ParsedList) -> String {
    let sets: Vec<String> = list
        .sets
        .iter()
        .map(|(kind, set)| {
            let kind = *kind as u8;
            format!("{kind} {:?} {:?}", pieces(&set.exact), pieces(&set.domains))
        })
        .collect();
    let typed = list.typed.each_ref().map(|rules| {
        let rules = rules.iter();
        let rules = rules.map(|(types, names)| format!("{types:?} {:?}", pieces(names)));
        rules.collect::<Vec<_>>()
    });
    format!(
        "{sets:?} {typed:?} {:?} {}",
        list.other_lines,
        crate::engine::FilterLoadReport::to_json(&list.report)
    )
}

#[test]
fn parsed_list_roundtrips_names_slots_lines_and_report() {
    let list = parsed(PARSED_RULES);
    assert_eq!(list.sets.len(), 2);
    assert_eq!(list.typed.each_ref().map(Vec::len), [2, 1]);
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
        let sealed = body_of(&[Kind::Block], &[runs.clone()], [&[]; 2]);
        let sealed = reseal(&sealed, [1; 32]);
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
        let sealed = reseal(&body_of(&kinds, &[], [&[]; 2]), [1; 32]);
        assert_eq!(decode_list(&sealed, [1; 32]).is_ok(), whole);
    }
}

#[test]
fn a_sealed_list_of_types_out_of_order_is_rejected() {
    let (a, mx) = (RecordType::A, RecordType::MX);
    let only = |types: &[RecordType]| TypeSet::Only(types.into());
    let except = |types: &[RecordType]| TypeSet::Except(types.into());
    for (rules, whole) in [
        (&[only(&[a]), only(&[a, mx]), except(&[a])][..], true),
        (&[only(&[a, mx]), only(&[a])], false),
        (&[only(&[a]), only(&[a])], false),
        (&[except(&[a]), only(&[a])], false),
        (&[only(&[mx, a])], false),
        (&[except(&[a, a])], false),
        (&[only(&[])], false),
    ] {
        for typed in [[rules, &[]], [&[], rules]] {
            let sealed = reseal(&body_of(&[], &[], typed), [1; 32]);
            assert_eq!(decode_list(&sealed, [1; 32]).is_ok(), whole, "{rules:?}");
        }
    }
}

#[test]
fn a_sealed_list_with_bytes_left_over_is_rejected() {
    let whole = body_of(&[Kind::Block], &[], [&[]; 2]);
    assert!(decode_list(&reseal(&whole, [1; 32]), [1; 32]).is_ok());
    let longer = [&whole[..], &[0]].concat();
    assert!(decode_list(&reseal(&longer, [1; 32]), [1; 32]).is_err());
}

fn body_of(kinds: &[Kind], domains: &[Vec<Box<[u8]>>], typed: [&[TypeSet]; 2]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut write = |more: &[u8]| body.extend_from_slice(more);
    let mut w = Encoder::new(&mut write);
    encode_report(&mut w, &Default::default()).unwrap();
    encode_strings(&mut w, &[]).unwrap();
    w.len(kinds.len()).unwrap();
    for &kind in kinds {
        w.u8(kind as u8);
        encode_runs(&mut w, &[]).unwrap();
        encode_vec(&mut w, domains, |w, run| {
            encode_vec(w, run, |w, piece| w.blob(piece))
        })
        .unwrap();
    }
    for rules in typed {
        encode_vec(&mut w, rules, |w, types| {
            encode_type_set(w, types)?;
            encode_runs(w, &[])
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
            let plain = restored.sets.into_iter();
            let plain = plain.flat_map(|(_, set)| [set.exact, set.domains]);
            let typed = restored.typed.into_iter().flatten().map(|(_, names)| names);
            for run in plain.chain(typed).flatten() {
                assert!(Run::checked(run.pieces().to_vec()).is_some());
            }
        }
    }
    assert!(accepted > 0, "{accepted} of the mutations decoded");
}
