use super::*;

use std::collections::HashMap;

use crate::labels::POINTER;
use crate::{Name, Reader, Writer};

fn random(seed: &mut u64, below: usize) -> usize {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    (*seed % below as u64) as usize
}

fn some_name(seed: &mut u64) -> Name {
    let labels = (0..random(seed, 6)).map(|_| {
        let octets = 1 + random(seed, 2);
        (0..octets)
            .map(|_| [b'a', b'A', b'b', 0, 0xff][random(seed, 5)])
            .collect::<Vec<u8>>()
    });
    Name::from_labels(labels.collect()).unwrap()
}

/// Points each suffix to where the message first held it.
fn reference(names: &[Name], before: usize) -> Vec<u8> {
    let mut held: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut message = vec![0; before];
    for name in names {
        let key = name.canonical_key();
        let mut at = 0;
        loop {
            if key[at] == 0 {
                message.push(0);
                break;
            }
            if let Some(offset) = held.get(&key[at..]) {
                message.extend((POINTER | *offset as u16).to_be_bytes());
                break;
            }
            if message.len() < REACH {
                held.insert(key[at..].to_vec(), message.len());
            }
            let end = at + usize::from(key[at]) + 1;
            message.extend(&name.as_uncompressed_wire()[at..end]);
            at = end;
        }
    }
    message
}

#[test]
fn every_suffix_points_to_its_first_place_in_the_message() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut writer = Writer::new();
    for before in [0, 12, 300, REACH - 40, REACH + 1] {
        for count in [1, 3, 20, 400] {
            let names: Vec<Name> = (0..count).map(|_| some_name(&mut seed)).collect();
            writer.clear();
            writer.push_bytes(&vec![0; before]);
            for name in &names {
                name.encode(&mut writer);
            }
            assert_eq!(writer.buf, reference(&names, before), "{before} {count}");

            let mut reader = Reader::new(&writer.buf);
            reader.pos = before;
            for name in &names {
                assert!(Name::parse(&mut reader).unwrap().eq_ignore_case(name));
            }
            assert_eq!(reader.remaining(), 0);
        }
    }
}

#[test]
fn a_message_changed_by_its_caller_gets_no_wrong_pointer() {
    let name = Name::from_str("www.example.com").unwrap();
    for changed in [
        &[0u8; 40][..],
        &[0xC0; 40],
        &[3; 40],
        &[],
        &[0xC0, 1, 0xC0, 0],
        &[
            0xC0, 0, 0xC0, 2, 0xC0, 4, 0xC0, 6, 0xC0, 8, 0xC0, 10, 0xC0, 12,
        ],
    ] {
        let mut writer = Writer::new();
        name.encode(&mut writer);
        writer.buf.clear();
        writer.buf.extend_from_slice(changed);
        name.encode(&mut writer);
        assert_eq!(
            &writer.buf[changed.len()..],
            name.as_uncompressed_wire(),
            "{changed:?}"
        );
    }
}

#[test]
fn a_reply_points_into_its_question() {
    let asked = Name::from_str("www.example.com").unwrap();
    for (name, pointer) in [(asked.clone(), 12), (asked.suffix(2), 16)] {
        let mut writer = Writer::new();
        writer.begin_reply(1, asked.as_uncompressed_wire(), 1, 1);
        let end = writer.buf.len();
        name.encode(&mut writer);
        assert_eq!(writer.buf[end..], [0xC0, pointer], "{name}");
    }
}

#[test]
fn a_name_that_did_not_fit_is_not_pointed_to() {
    let name = Name::from_str("www.example.com").unwrap();
    let mut writer = Writer::with_limit(10);
    name.encode(&mut writer);
    assert!(writer.is_failed());
    assert!(writer.names.is_empty());
}

#[test]
fn a_name_out_of_reach_of_a_pointer_is_not_kept() {
    let name = Name::from_str("www.example.com").unwrap();
    let mut writer = Writer::new();
    writer.push_bytes(&vec![0; REACH]);
    name.encode(&mut writer);
    assert!(writer.names.is_empty());

    let [near, far, farther] =
        ["near.test", "far.test", "farther.test"].map(|name| Name::from_str(name).unwrap());
    let mut writer = Writer::new();
    near.encode(&mut writer);
    writer.push_bytes(&vec![0; REACH]);
    far.encode(&mut writer);
    farther.encode(&mut writer);
    assert!(is_recent(&mut writer, &near));
}

fn is_recent(writer: &mut Writer, name: &Name) -> bool {
    let name = name.as_uncompressed_wire();
    writer.names.again(name, &writer.buf).is_some()
}

#[test]
fn the_two_names_written_last_are_found_unhashed() {
    let [a, b, c] = ["a.test", "b.test", "c.test"].map(|name| Name::from_str(name).unwrap());
    let mut writer = Writer::new();
    a.encode(&mut writer);
    assert!(is_recent(&mut writer, &a));
    b.encode(&mut writer);
    assert!(is_recent(&mut writer, &a));
    c.encode(&mut writer);
    let held = [&a, &b, &c].map(|name| is_recent(&mut writer, name));
    assert_eq!(held, [true, false, true]);

    b.encode(&mut writer);
    assert!(is_recent(&mut writer, &b));

    writer.names.clear();
    assert!(!is_recent(&mut writer, &b));
}

#[test]
fn clearing_gives_back_what_a_hostile_message_grew() {
    let mut writer = Writer::new();
    for index in 0..2_000u32 {
        Name::from_str(&format!("n{index}"))
            .unwrap()
            .encode(&mut writer);
    }
    assert!(writer.names.slots.len() > KEPT_SLOTS);
    writer.clear();
    assert_eq!(writer.names.slots.capacity(), 0);

    for name in ["a.example", "b.example"] {
        Name::from_str(name).unwrap().encode(&mut writer);
    }
    let kept = writer.names.slots.len();
    assert!(kept > 0);
    writer.clear();
    assert_eq!(writer.names.slots.len(), kept);
    assert!(writer.names.slots.iter().all(|slot| slot.pointer == 0));
}
