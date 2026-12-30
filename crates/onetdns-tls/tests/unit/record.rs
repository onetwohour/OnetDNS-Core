use super::*;
use crate::testing::record;

impl<'a> TlsRecord<'a> {
    /// The one record `wire` holds.
    pub(crate) fn from_wire(wire: &'a mut [u8]) -> Self {
        let len = wire.len();
        let (record, used) = Self::parse(wire).unwrap().unwrap();
        assert_eq!(used, len);
        record
    }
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
fn a_record_of_no_known_type_is_refused_on_its_header() {
    for (content_type, known) in [
        (19, false),
        (20, true),
        (23, true),
        (24, false),
        (b'G', false),
    ] {
        let mut wire = header(ContentType(content_type), 1);
        let expected = if known {
            Ok(None)
        } else {
            Err(TlsError::UnexpectedMessage)
        };
        assert_eq!(TlsRecord::parse(&mut wire), expected, "{content_type}");
    }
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
