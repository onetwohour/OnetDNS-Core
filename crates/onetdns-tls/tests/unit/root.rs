use super::*;

#[test]
fn handshake_roundtrip() {
    let msg = HandshakeMsg::new(HandshakeType::ClientHello, vec![0xAA; 300]);
    let bytes = msg.encode();

    assert_eq!(bytes.len(), 4 + 300);
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..4], &[0x00, 0x01, 0x2C]);
    let (back, consumed) = HandshakeMsg::parse(&bytes).unwrap().unwrap();
    assert_eq!(consumed, 304);
    assert_eq!(back, msg);
}

#[test]
fn handshake_reader_spans_records() {
    let msg = HandshakeMsg::new(HandshakeType::ServerHello, vec![7; 50]);
    let full = msg.encode();
    let accepts = [HandshakeType::ServerHello];
    let mut hr = HandshakeReader::new();
    hr.feed(&full[..20]).unwrap();
    assert!(hr.next_message(&accepts).unwrap().is_none());
    hr.feed(&full[20..]).unwrap();
    assert_eq!(hr.next_message(&accepts).unwrap().unwrap(), msg);
}

#[test]
fn wire_vectors_roundtrip() {
    let mut w = Writer::new();
    w.u16(0x0304);
    w.vec8(|w| w.bytes(b"abc"));
    w.vec16(|w| {
        w.u8(1);
        w.u8(2);
    });
    w.vec24(|w| w.bytes(&[9, 9, 9, 9]));

    let mut r = Reader::new(&w.buf);
    assert_eq!(r.u16().unwrap(), 0x0304);
    assert_eq!(r.vec8().unwrap(), b"abc");
    assert_eq!(r.vec16().unwrap(), &[1, 2]);
    assert_eq!(r.vec24().unwrap(), &[9, 9, 9, 9]);
    assert!(r.is_empty());
}

#[test]
fn wire_bounds_checked() {
    let mut r = Reader::new(&[0x00, 0x05]);
    assert_eq!(r.vec16(), Err(TlsError::Decode));
}
