use super::*;

#[test]
fn token_depends_on_the_key_and_the_connection_id() {
    let key = ResetKey::derive(b"private key");
    assert_eq!(
        key.token(b"SERVERID"),
        ResetKey::derive(b"private key").token(b"SERVERID")
    );
    assert_ne!(key.token(b"SERVERID"), key.token(b"SERVERIE"));
    assert_ne!(
        key.token(b"SERVERID"),
        ResetKey::derive(b"other key").token(b"SERVERID")
    );
}

#[test]
fn the_sockets_of_an_address_make_different_tokens() {
    let token = |secret: &[u8], socket| {
        let key = ResetKey::derive(secret).for_socket(socket);
        key.token(b"SERVERID")
    };
    assert_eq!(token(b"private key", 1), token(b"private key", 1));
    assert_ne!(token(b"private key", 0), token(b"private key", 1));
    assert_ne!(token(b"private key", 1), token(b"other key", 1));
}

#[test]
fn reset_is_a_short_header_packet_smaller_than_what_it_answers() {
    let key = ResetKey::derive(b"private key");
    let mut reset = Vec::new();
    for received in [0, 1, 20, MIN_RESET_LEN] {
        assert!(
            !key.reset_for(b"SERVERID", received, &mut reset),
            "{received}"
        );
    }
    for received in [MIN_RESET_LEN + 1, 30, MAX_RESET_LEN + 1, 44, 1200] {
        assert!(key.reset_for(b"SERVERID", received, &mut reset));
        assert!(
            reset.len() >= MIN_RESET_LEN && reset.len() < received,
            "{received}"
        );
        assert_eq!(reset.len(), (received - 1).min(MAX_RESET_LEN));
        assert_eq!(reset[0] & 0xc0, 0x40, "header form 0, fixed bit 1");
        assert_eq!(reset[reset.len() - TOKEN_LEN..], key.token(b"SERVERID"));
    }
    assert_eq!(
        onetdns_core::test_alloc::peak(|| key.reset_for(b"SERVERID", 1200, &mut reset)),
        0,
        "reset 을 만드는 데 할당했습니다"
    );
}
