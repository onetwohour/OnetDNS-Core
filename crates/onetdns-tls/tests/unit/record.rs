use super::*;
use crate::testing::record;

thread_local! {
    pub(super) static RECORDS_CHECKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<'a> TlsRecord<'a> {
    /// The one record `wire` holds.
    pub(crate) fn from_wire(wire: &'a mut [u8]) -> Self {
        let len = wire.len();
        let (record, used) = Self::parse(wire).unwrap().unwrap();
        assert_eq!(used, len);
        record
    }
}

fn handshake_record(payload: &[u8]) -> Vec<u8> {
    record(ContentType::Handshake, payload)
}

#[test]
fn a_record_is_parsed_once_its_last_byte_is_in() {
    let mut wire = [22, 3, 3, 0, 5, 1, 2, 3, 4, 5, 23];
    for end in 0..10 {
        assert_eq!(TlsRecord::parse(&mut wire[..end]), Ok(None), "{end}바이트");
    }
    let (record, used) = TlsRecord::parse(&mut wire).unwrap().unwrap();
    assert_eq!(used, 10);
    assert_eq!(record.content_type, ContentType::Handshake);
    assert_eq!(record.version, LEGACY_VERSION);
    assert_eq!(record.fragment, [1, 2, 3, 4, 5]);
}

#[test]
fn a_record_past_the_limit_is_refused_on_its_header() {
    for (len, expected) in [
        (MAX_CIPHERTEXT, Ok(None)),
        (MAX_CIPHERTEXT + 1, Err(TlsError::RecordOverflow)),
    ] {
        let mut wire = header(ContentType::ApplicationData, len);
        assert_eq!(TlsRecord::parse(&mut wire), expected, "{len}바이트");
    }
}

#[test]
fn a_record_reader_yields_each_record_however_the_bytes_arrive() {
    let records = [
        record(ContentType::Handshake, &[1, 2, 3]),
        record(ContentType::ApplicationData, &[4, 5]),
        record(ContentType::ApplicationData, &[6]),
    ];
    let wire = records.concat();
    for size in 1..=wire.len() {
        let mut reader = RecordReader::new();
        let mut read = Vec::new();
        for chunk in wire.chunks(size) {
            reader.feed(chunk);
            while let Some(next) = reader.next_record().unwrap() {
                read.push(record(next.content_type, next.fragment));
            }
        }
        assert_eq!(read, records, "{size}바이트씩");
    }
}

#[test]
/// Records already read are dropped when more bytes come, so a long connection keeps only what
/// it has not read.
fn a_record_reader_keeps_only_unread_bytes() {
    let record = record(ContentType::ApplicationData, &[0; 100]);
    let mut reader = RecordReader::new();
    for _ in 0..1000 {
        reader.feed(&record);
        assert!(reader.next_record().unwrap().is_some());
    }
    reader.feed(&record[..3]);
    assert_eq!(
        reader.buf.len(),
        3,
        "읽은 레코드를 버리지 않고 쌓아 두었습니다"
    );
}

#[test]
fn a_record_reader_gives_its_buffer_back_between_records() {
    let record = record(ContentType::ApplicationData, &[0; 100]);
    let mut reader = RecordReader::new();
    assert!(reader.release());
    reader.feed(&record);
    assert!(!reader.release(), "읽지 않은 레코드를 버렸습니다");
    assert!(reader.next_record().unwrap().is_some());
    assert!(reader.release() && reader.buf.capacity() == 0);
    reader.feed(&record);
    assert!(reader.next_record().unwrap().is_some());
}

#[test]
/// However its bytes arrive, the ClientHello is complete exactly when its last record is, and
/// what follows it is left to the handshake.
fn a_client_hello_is_complete_with_its_last_record_however_it_arrives() {
    let hello = [1, 0, 0, 6, 3, 3, 0, 0, 0, 0];
    let mut wire = handshake_record(&hello[..2]);
    wire.extend(handshake_record(&hello[2..7]));
    wire.extend(handshake_record(&hello[7..]));
    let complete_at = wire.len();
    wire.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    let mut scan = ClientHelloScan::default();
    for end in 0..=wire.len() {
        assert_eq!(
            scan.complete(&wire[..end]),
            Ok(end >= complete_at),
            "{end}바이트까지 받았을 때"
        );
    }
}

#[test]
/// The longest ClientHello the protocol allows, cut into one-byte records and sent a byte at a
/// time, ends exactly at the prefix limit, and each record is checked once rather than once
/// per arrival.
fn the_longest_client_hello_in_one_byte_records_fills_the_prefix() {
    let body = HandshakeType::ClientHello.max_len();
    let [_, high, middle, low] = u32::try_from(body).unwrap().to_be_bytes();
    let wire: Vec<u8> = [1, high, middle, low]
        .into_iter()
        .chain(std::iter::repeat_n(0, body))
        .flat_map(|byte| handshake_record(&[byte]))
        .collect();
    assert_eq!(wire.len(), MAX_CLIENT_HELLO_PREFIX);
    RECORDS_CHECKED.with(|checked| checked.set(0));
    let mut scan = ClientHelloScan::default();
    for end in 0..wire.len() {
        assert_eq!(
            scan.complete(&wire[..end]),
            Ok(false),
            "{end}바이트까지 받았을 때"
        );
    }
    assert_eq!(scan.complete(&wire), Ok(true));
    assert_eq!(
        RECORDS_CHECKED.with(std::cell::Cell::get),
        4 + body,
        "레코드마다 한 번만 검사해야 합니다"
    );
}

#[test]
/// A ClientHello longer than the protocol allows, or a record running past the end of the
/// ClientHello, fails on its header before the bytes it announces arrive.
fn a_header_past_the_client_hello_is_refused() {
    let longest = HandshakeType::ClientHello.max_len();
    for (len, expected) in [
        (longest, Ok(false)),
        (
            longest + 1,
            Err("TLS ClientHello is longer than the protocol allows"),
        ),
    ] {
        let [_, high, middle, low] = u32::try_from(len).unwrap().to_be_bytes();
        let header = handshake_record(&[1, high, middle, low]);
        assert_eq!(
            ClientHelloScan::default().complete(&header),
            expected,
            "{len}바이트 ClientHello"
        );
    }
    let past_the_end = Err("A TLS record runs past the end of the ClientHello");
    // Two bytes of body follow the header, and the next record announces three.
    let mut wire = handshake_record(&[1, 0, 0, 2]);
    wire.extend_from_slice(&[22, 3, 1, 0, 3]);
    assert_eq!(ClientHelloScan::default().complete(&wire), past_the_end);
    // The record that completes the header holds a byte past the one-byte body.
    let wire = handshake_record(&[1, 0, 0, 1, 0, 0]);
    assert_eq!(ClientHelloScan::default().complete(&wire), past_the_end);
}
