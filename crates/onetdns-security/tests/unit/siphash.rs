use super::*;

fn hash(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut h = SipHasher13::new_with_keys(k0, k1);
    h.write(data);
    h.finish()
}

#[test]
fn deterministic_and_keyed() {
    assert_eq!(hash(1, 2, b"hello"), hash(1, 2, b"hello"));

    assert_ne!(hash(1, 2, b"hello"), hash(3, 4, b"hello"));

    assert_ne!(hash(1, 2, b"hello"), hash(1, 2, b"hellp"));
}

#[test]
/// Appendix A of the SipHash paper: key 00..0f, input 00, 01, ... up to the length.
fn siphash24_matches_reference_vectors() {
    let k0 = u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]);
    let k1 = u64::from_le_bytes([8, 9, 10, 11, 12, 13, 14, 15]);
    let run = |len: usize| {
        let input: Vec<u8> = (0..len as u8).collect();
        let mut h = SipHasher24::new_with_keys(k0, k1);
        h.write(&input);
        h.finish()
    };
    assert_eq!(run(0), 0x726f_db47_dd0e_0e31, "빈 입력");
    assert_eq!(run(1), 0x74f8_39c5_93dc_67fd, "1바이트");
    assert_eq!(run(8), 0x93f5_f579_9a93_2462, "8바이트(블록 경계)");
    assert_eq!(run(15), 0xa129_ca61_49be_45e5, "15바이트");

    let mut thirteen = SipHasher13::new_with_keys(k0, k1);
    thirteen.write(&[]);
    assert_ne!(thirteen.finish(), run(0));
}

#[test]
fn streaming_equals_oneshot() {
    let mut a = SipHasher13::new_with_keys(9, 9);
    a.write(b"abcdef");
    a.write(b"ghijklmno");
    let one = {
        let mut h = SipHasher13::new_with_keys(9, 9);
        h.write(b"abcdefghijklmno");
        h.finish()
    };
    assert_eq!(a.finish(), one);
}

#[test]
#[allow(deprecated)]
fn any_split_hashes_as_the_standard_hasher_does() {
    use std::hash::Hasher;
    let input: Vec<u8> = (0..40).map(|i| 0xFF - i * 5).collect();
    for len in 0..=input.len() {
        let mut standard = std::hash::SipHasher::new_with_keys(3, 5);
        standard.write(&input[..len]);
        for first in 0..=len {
            for second in first..=len {
                let mut split = SipHasher24::new_with_keys(3, 5);
                split.write(&input[..first]);
                split.write(&input[first..second]);
                split.write(&input[second..len]);
                assert_eq!(split.finish(), standard.finish(), "{len} {first} {second}");
            }
        }
    }
}
