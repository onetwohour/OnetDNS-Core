use super::*;

#[test]
fn frame_header_roundtrip() {
    let h = FrameHeader::new(frame_type::HEADERS, flags::END_HEADERS, 3, 1000);
    let bytes = h.encode();
    assert_eq!(bytes.len(), 9);
    let back = FrameHeader::parse(&bytes).unwrap();
    assert_eq!(back, h);
    assert_eq!(back.length, 1000);
    assert_eq!(back.frame_type, frame_type::HEADERS);
    assert!(back.has_flag(flags::END_HEADERS));
    assert_eq!(back.stream_id, 3);
}

#[test]
fn reserved_bit_masked() {
    let mut bytes = FrameHeader::new(frame_type::DATA, 0, 1, 0).encode();
    bytes[5] |= 0x80;
    let h = FrameHeader::parse(&bytes).unwrap();
    assert_eq!(h.stream_id, 1);
}

#[test]
fn write_frame_layout() {
    let mut out = Vec::new();
    write_frame(&mut out, frame_type::DATA, flags::END_STREAM, 1, b"hello");
    assert_eq!(out.len(), 9 + 5);
    let h = FrameHeader::parse(&out).unwrap();
    assert_eq!(h.length, 5);
    assert!(h.has_flag(flags::END_STREAM));
    assert_eq!(&out[9..], b"hello");
}

#[test]
fn large_length_24bit() {
    let h = FrameHeader::new(frame_type::DATA, 0, 1, 0x00FF_FFFF);
    let back = FrameHeader::parse(&h.encode()).unwrap();
    assert_eq!(back.length, 0x00FF_FFFF);
}

#[test]
fn http2_parsers_no_panic_on_adversarial_input() {
    use crate::hpack::{decode_int, Decoder as HpackDecoder};
    use crate::huffman;
    let mut seed: u32 = 0x2468_ace0;
    let mut rng = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for _ in 0..30000 {
        let len = (rng() % 128) as usize;
        let v: Vec<u8> = (0..len).map(|_| (rng() & 0xff) as u8).collect();
        let _ = FrameHeader::parse(&v);
        let _ = decode_int(&v, ((rng() % 8) + 1) as u8);
        let _ = huffman::decode(&mut Vec::new(), &v);
        let mut dec = HpackDecoder::new(4096);
        let _ = dec.decoded(&v);
    }
}
