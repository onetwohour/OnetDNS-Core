use super::*;

#[test]
/// A change to these bytes is a change to the handoff protocol; every supervisor reads the
/// hello first.
fn the_messages_read_and_write_fixed_bytes() {
    let own = Hello::own();
    let mut expected = PROTOCOL.to_be_bytes().to_vec();
    expected.extend_from_slice(&(VERSION.len() as u32).to_be_bytes());
    expected.extend_from_slice(VERSION.as_bytes());
    assert_eq!((own.kind, own.payload.to_vec()), (0x10, expected));

    let mut fixed = Frame::new(HELLO);
    fixed
        .payload
        .extend_from_slice(&[0, 0, 0, 7, 0, 0, 0, 5, b'1', b'.', b'2', b'.', b'3']);
    let hello = Hello::read(&fixed).unwrap();
    assert_eq!((hello.protocol, hello.version.as_str()), (7, "1.2.3"));
    fixed.payload.push(0xff);
    let later = Hello::read(&fixed).expect("고정 필드 뒤는 읽지 않아야 합니다");
    assert_eq!((later.protocol, later.version.as_str()), (7, "1.2.3"));
    fixed.payload.truncate(10);
    assert!(Hello::read(&fixed).is_err());
    let mut ready = Frame::new(READY);
    ready.payload.push(0);
    assert!(is_bare(&ready, READY));
    ready.payload.push(2);
    assert!(!is_bare(&ready, READY));

    assert_eq!(
        [
            READY,
            SUCCESSOR,
            RUN,
            TAKE_OVER,
            LINK,
            NO_SUCCESSOR,
            END,
            CANCEL
        ],
        [0x11, 0x12, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25]
    );
    let refusal = no_successor("memory");
    assert_eq!(
        *refusal.payload,
        [0, 0, 0, 6, b'm', b'e', b'm', b'o', b'r', b'y']
    );
    assert_eq!(read_reason(&refusal).unwrap(), "memory");
}
