use super::*;

#[test]
fn record_roundtrip() {
    let rec = TlsRecord::new(ContentType::Handshake, vec![1, 2, 3, 4, 5]);
    let bytes = rec.encode();

    assert_eq!(bytes.len(), 10);
    assert_eq!(bytes[0], 22);
    assert_eq!(&bytes[1..3], &[0x03, 0x03]);
    assert_eq!(&bytes[3..5], &[0x00, 0x05]);

    let (back, consumed) = TlsRecord::parse(&bytes).unwrap().unwrap();
    assert_eq!(consumed, 10);
    assert_eq!(back, rec);
}

#[test]
fn record_incomplete_returns_none() {
    let rec = TlsRecord::new(ContentType::ApplicationData, vec![9; 100]);
    let bytes = rec.encode();

    assert!(TlsRecord::parse(&bytes[..4]).unwrap().is_none());
    assert!(TlsRecord::parse(&bytes[..50]).unwrap().is_none());
    assert!(TlsRecord::parse(&bytes).unwrap().is_some());
}

#[test]
fn record_overflow_errors() {
    let mut bytes = vec![23u8, 0x03, 0x03];
    bytes.extend_from_slice(&0xFFFFu16.to_be_bytes());
    bytes.extend_from_slice(&[0u8; 10]);
    assert_eq!(TlsRecord::parse(&bytes), Err(TlsError::RecordOverflow));
}

#[test]
fn record_reader_streams_multiple() {
    let r1 = TlsRecord::new(ContentType::Handshake, vec![1, 2, 3]);
    let r2 = TlsRecord::new(ContentType::ApplicationData, vec![4, 5]);
    let r3 = TlsRecord::new(ContentType::ApplicationData, vec![6]);
    let mut stream = r1.encode();
    stream.extend_from_slice(&r2.encode());
    let r3_start = stream.len();
    stream.extend_from_slice(&r3.encode());

    let mut rr = RecordReader::new();

    rr.feed(&stream[..4]);
    assert!(rr.next_record().unwrap().is_none());
    rr.feed(&stream[4..r3_start + 2]);
    assert_eq!(rr.next_record().unwrap().unwrap(), r1);
    assert_eq!(rr.next_record().unwrap().unwrap(), r2);
    assert!(rr.next_record().unwrap().is_none());
    rr.feed(&stream[r3_start + 2..]);
    assert_eq!(rr.next_record().unwrap().unwrap(), r3);
    assert!(rr.next_record().unwrap().is_none());
}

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
