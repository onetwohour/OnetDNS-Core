use super::*;
use std::sync::Arc;

use onetdns_core::memory::Budget;

use crate::sql::Query;
use crate::testing::rows;

#[test]
fn url_parsing() {
    let s = MysqlZoneSource::from_url("mysql://dns:pw@h:3307/zdb", "zones").unwrap();
    assert_eq!(s.user, "dns");
    assert_eq!(s.password.as_str(), "pw");
    assert_eq!(format!("{:?}", s.password), "<redacted>");
    assert_eq!(s.host, "h");
    assert_eq!(s.port, 3307);
    assert_eq!(s.database, "zdb");
    let d = MysqlZoneSource::from_url("mariadb://h/db", "z").unwrap();
    assert_eq!(d.user, "root");
    assert_eq!(d.port, 3306);
    let encoded = MysqlZoneSource::from_url("mysql://dns:a%2Fb@h/zdb", "z").unwrap();
    assert_eq!(
        encoded.password.as_str(),
        "a/b",
        "비밀번호의 퍼센트 인코딩을 풀어야 합니다"
    );
}

#[test]
fn lenenc_variants() {
    assert_eq!(lenenc_int(&[0x05], 0), Some((5, 1)));
    assert_eq!(lenenc_int(&[0xfc, 0x10, 0x01], 0), Some((0x0110, 3)));
    assert_eq!(
        lenenc_int(&[0xfd, 0x01, 0x02, 0x03], 0),
        Some((0x030201, 4))
    );
}

/// Mixing them would turn the origin into the root.
#[test]
fn text_row_parse_with_null() {
    let mut b = vec![6];
    b.extend_from_slice(b"ex.com");
    b.push(0xfb);
    let [origin, zone] = parse_text_row(&b).unwrap();
    assert_eq!(origin, Some("ex.com"));
    assert_eq!(zone, None);
}

#[test]
fn a_row_value_that_is_not_utf8_is_refused() {
    let error = parse_text_row(&[1, b'a', 2, b'x', 0xe9]).unwrap_err();
    assert!(error.contains("UTF-8"), "{error}");
}

#[test]
fn a_result_without_exactly_two_columns_is_refused() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let packet = |seq: u8, body: &[u8]| {
            let mut out = (body.len() as u32).to_le_bytes();
            out[3] = seq;
            let mut out = out.to_vec();
            out.extend_from_slice(body);
            out
        };
        for ncols in [1u8, 3, 2] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).unwrap();
            let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
            socket.read_exact(&mut vec![0; len]).unwrap();
            let mut reply = packet(1, &[ncols]);
            let mut seq = 2;
            for _ in 0..ncols {
                reply.extend(packet(seq, b"def"));
                seq += 1;
            }
            let mut row = Vec::new();
            for value in [&b"a.test"[..], b"zone"] {
                row.push(value.len() as u8);
                row.extend_from_slice(value);
            }
            reply.extend(packet(seq, &row));
            reply.extend(packet(seq + 1, &[0xfe, 0, 0, 2, 0]));
            socket.write_all(&reply).unwrap();
        }
    });
    let query = || {
        let mut conn = MyConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
        rows(&mut conn)
    };
    for ncols in [1, 3] {
        assert!(query().is_err(), "열 {ncols}개짜리 결과를 받아들였습니다");
    }
    assert_eq!(
        query().unwrap(),
        [("a.test".to_string(), "zone".to_string())]
    );
    server.join().unwrap();
}

#[test]
fn a_payload_continues_across_packets_and_is_paid_for_before_it_is_read() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut full = vec![0xff, 0xff, 0xff, 0];
        full.resize(4 + MAX_PACKET_PAYLOAD, b'x');
        socket.write_all(&full).unwrap();
        socket.write_all(&[3, 0, 0, 1, b'a', b'b', b'c']).unwrap();
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(&[200, 0, 0, 0]).unwrap();
        let _ = socket.read(&mut [0; 1]);
    });
    let connect = || MyConn::connect("127.0.0.1", port, Duration::from_secs(10)).unwrap();
    let mut whole = connect();
    whole.read_packet().unwrap();
    assert_eq!(whole.payload.len(), MAX_PACKET_PAYLOAD + 3);
    assert_eq!(whole.share.held(), whole.payload.capacity());
    assert!(
        whole.payload.ends_with(b"xabc"),
        "이어지는 패킷을 붙이지 않았습니다"
    );
    let mut small = connect();
    small.share = Share::new(Arc::new(Budget::new(199)));
    let error = small.read_packet().unwrap_err();
    assert!(
        error.contains("memory"),
        "본문을 기다리기 전에 거부해야 합니다: {error}"
    );
    drop(small);
    server.join().unwrap();
}

#[test]
fn a_row_the_caller_refuses_leaves_the_connection_ready_for_the_next_query() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        for _ in 0..2 {
            let mut head = [0u8; 4];
            socket.read_exact(&mut head).unwrap();
            socket
                .read_exact(&mut vec![0; usize::from(head[0])])
                .unwrap();
            let bodies: [&[u8]; 6] = [&[2], b"def", b"def", b"\x01a\x01x", b"\x01b\x01y", b"\xfe"];
            for (seq, body) in (1..).zip(bodies) {
                socket.write_all(&[body.len() as u8, 0, 0, seq]).unwrap();
                socket.write_all(body).unwrap();
            }
        }
    });
    let mut conn = MyConn::connect("127.0.0.1", port, Duration::from_secs(5)).unwrap();
    let mut given = 0;
    let refused = conn.rows("SELECT 1", &mut |_, _| {
        given += 1;
        Err("no".into())
    });
    assert_eq!((refused, given), (Err("no".into()), 1));
    let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(rows(&mut conn).unwrap(), [pair("a", "x"), pair("b", "y")]);
    server.join().unwrap();
}

/// An empty password must give an empty response.
#[test]
fn native_scramble_known_vector() {
    let scramble: Vec<u8> = (0u8..20).collect();
    let r = scramble_native(b"pass", &scramble);
    assert_eq!(r.len(), 20);

    assert!(compute_auth("mysql_native_password", b"", &scramble).is_empty());

    assert_eq!(r, scramble_native(b"pass", &scramble));

    let h1 = sha1(b"pass");
    let recovered: Vec<u8> = r.iter().zip(h1.iter()).map(|(a, b)| a ^ b).collect();
    let h2 = sha1(&h1);
    let mut cat = scramble.clone();
    cat.extend_from_slice(&h2);
    assert_eq!(recovered, sha1(&cat).to_vec());
}

#[test]
fn sha256_scramble_shape() {
    let scramble: Vec<u8> = (0u8..20).collect();
    let r = scramble_sha256(b"secret", &scramble);
    assert_eq!(r.len(), 32);
}

#[test]
fn handshake_v10_parse() {
    let mut p = vec![0x0a];
    p.extend_from_slice(b"8.0.0");
    p.push(0);
    p.extend_from_slice(&[1, 2, 3, 4]);
    p.extend_from_slice(&[10, 11, 12, 13, 14, 15, 16, 17]);
    p.push(0);
    p.extend_from_slice(&[0xff, 0xf7]);
    p.push(45);
    p.extend_from_slice(&[0x02, 0x00]);
    p.extend_from_slice(&[0xff, 0x81]);
    p.push(21);
    p.extend_from_slice(&[0u8; 10]);
    p.extend_from_slice(&[20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0]);
    p.extend_from_slice(b"mysql_native_password");
    p.push(0);
    let (scramble, plugin) = parse_handshake(&p).unwrap();
    assert_eq!(plugin, "mysql_native_password");
    assert_eq!(scramble.len(), 20);
    assert_eq!(&scramble[..8], &[10, 11, 12, 13, 14, 15, 16, 17]);
}

/// These parsers are crate-private, out of reach of the integration sweep, so they are fuzzed here.
mod fuzz {
    use super::super::*;
    use onetdns_core::fuzz::{havoc, Rng};

    #[test]
    fn wire_parsers_never_panic_on_malformed_bytes() {
        let mut handshake = vec![10u8];
        handshake.extend_from_slice(b"8.0.36\0");
        handshake.extend_from_slice(&[1, 0, 0, 0]);
        handshake.extend_from_slice(b"ABCDEFGH\0");
        handshake.extend_from_slice(&[0xFF, 0xFF, 0x2D, 0x02, 0x00, 0xFF, 0xC3, 21]);
        handshake.extend_from_slice(&[0; 10]);
        handshake.extend_from_slice(b"IJKLMNOPQRST\0");
        handshake.extend_from_slice(b"caching_sha2_password\0");

        let row = vec![5u8, b'a', b'.', b'c', b'o', b'm', 1, b'A', 0xFB];

        let mut rng = Rng::new(0x4D59_5351_4C00_0001);
        for index in 0..20_000u32 {
            let bytes = match index % 3 {
                0 => rng.rand_bytes(200),
                1 => havoc(&mut rng, &handshake),
                _ => havoc(&mut rng, &row),
            };
            let _ = parse_handshake(&bytes);
            let _ = parse_text_row(&bytes);
        }
    }
}
