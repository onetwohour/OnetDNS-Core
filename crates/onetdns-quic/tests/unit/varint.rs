use super::*;

#[test]
fn rfc9000_examples() {
    let mut o = Vec::new();
    write(&mut o, 151_288_809_941_952_652);
    assert_eq!(o, vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]);
    assert_eq!(read(&o).unwrap(), (151_288_809_941_952_652, 8));

    let mut o = Vec::new();
    write(&mut o, 494_878_333);
    assert_eq!(o, vec![0x9d, 0x7f, 0x3e, 0x7d]);

    let mut o = Vec::new();
    write(&mut o, 15293);
    assert_eq!(o, vec![0x7b, 0xbd]);

    let mut o = Vec::new();
    write(&mut o, 37);
    assert_eq!(o, vec![0x25]);
    assert_eq!(read(&[0x25]).unwrap(), (37, 1));
}

#[test]
fn roundtrip_boundaries() {
    for v in [
        0u64,
        63,
        64,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        (1 << 62) - 1,
    ] {
        let mut o = Vec::new();
        write(&mut o, v);
        assert_eq!(o.len(), len(v));
        assert_eq!(read(&o).unwrap(), (v, len(v)));
    }
}

#[test]
fn two_byte_decode_value_masks_prefix() {
    assert_eq!(read(&[0x7b, 0xbd]).unwrap(), (15293, 2));
}
