use super::*;

use onetdns_core::memory::Budget;
use onetdns_core::test_time::WAIT;

use crate::testing::rows;

#[test]
fn url_parsing() {
    let s = PostgresZoneSource::from_url("postgres://dns:s3cret@db.host:6543/zonesdb", "zones")
        .unwrap();
    assert_eq!(s.user, "dns");
    assert_eq!(s.password.as_str(), "s3cret");
    assert_eq!(format!("{:?}", s.password), "<redacted>");
    assert_eq!(s.host, "db.host");
    assert_eq!(s.port, 6543);
    assert_eq!(s.database, "zonesdb");
    assert_eq!(s.table, "zones");

    let d = PostgresZoneSource::from_url("postgresql://host/db", "z").unwrap();
    assert_eq!(d.user, "postgres");
    assert_eq!(d.port, 5432);
    assert_eq!(d.host, "host");

    let q = PostgresZoneSource::from_url("postgres://dns:pa?ss@db/zones", "z").unwrap();
    assert_eq!(q.password.as_str(), "pa?ss");
    assert_eq!(q.host, "db");
}

#[test]
fn data_row_parse() {
    let mut body = Vec::new();
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&3i32.to_be_bytes());
    body.extend_from_slice(b"abc");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    let [origin, zone] = parse_data_row(&body).unwrap();
    assert_eq!(origin, Some("abc"));
    assert_eq!(zone, None);
}

#[test]
fn a_message_is_paid_for_before_its_body_is_read() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(b"N\0\0\0\x0ehello world").unwrap();
        socket.write_all(&[b'D', 0x7f, 0xff, 0xff, 0xff]).unwrap();
        let _ = socket.read(&mut [0; 1]);
    });
    let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
    let budget = Arc::new(Budget::new(10));
    conn.share = Share::new(budget.clone());
    assert_eq!(conn.recv(), Ok(b'N'));
    assert_eq!(
        (conn.body.as_slice(), budget.used()),
        (&b"hello worl"[..], 10)
    );
    conn.recv_header().ok();
    drop(conn);
    server.join().unwrap();
}

#[test]
fn a_row_without_exactly_two_columns_is_refused() {
    for ncols in [0u16, 1, 3] {
        let mut body = ncols.to_be_bytes().to_vec();
        for _ in 0..ncols {
            body.extend_from_slice(&1i32.to_be_bytes());
            body.push(b'x');
        }
        assert!(
            parse_data_row(&body).is_err(),
            "열 {ncols}개짜리 행을 받아들였습니다"
        );
    }
}

#[test]
fn a_row_value_that_is_not_utf8_is_refused() {
    let mut body = vec![0u8, 2];
    for value in [&b"a"[..], &[b'x', 0xe9]] {
        body.extend_from_slice(&(value.len() as i32).to_be_bytes());
        body.extend_from_slice(value);
    }
    let error = parse_data_row(&body).unwrap_err();
    assert!(error.contains("UTF-8"), "{error}");
}

/// The RFC 7677 vector.
#[test]
fn pbkdf2_rfc7677_vector() {
    let salt = from_base64("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let mut salted = Pbkdf2::start(b"pencil", &salt);
    salted.iterate(4095);
    let salted = salted.finish();
    let client_key = hmac_sha256(&salted[..], b"Client Key");
    let stored_key = sha256(&client_key);
    let auth_message = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(client_sig.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    assert_eq!(
        to_base64(&proof),
        "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
    );

    let server_key = hmac_sha256(&salted[..], b"Server Key");
    let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
    assert_eq!(
        to_base64(&server_sig),
        "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
    );
}

#[test]
fn a_salted_password_is_kept_while_the_salt_and_the_count_stay() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
    let mut salted = |password: &str, salt: &[u8], count| {
        let hash = conn.salted_password(password, salt.to_vec(), count);
        hash.map(|hash| *hash)
    };
    let count = 3 * MIN_SCRAM_ITERATIONS;
    let mut whole = Pbkdf2::start(b"pencil", b"salt");
    whole.iterate(count - 1);
    assert_eq!(salted("pencil", b"salt", count).unwrap(), *whole.finish());
    let first = salted("pencil", b"salt", 4096).unwrap();
    assert_eq!(salted("eraser", b"salt", 4096).unwrap(), first);
    let other = salted("pencil", b"other", 4096).unwrap();
    assert_ne!(other, first);
    assert_ne!(salted("pencil", b"other", 4097).unwrap(), other);
    let stop = Arc::new(Signal::default());
    conn.stop = Some(stop.clone());
    stop.raise();
    let error = conn.salted_password("pencil", b"salt".to_vec(), u32::MAX);
    assert!(error.unwrap_err().contains("4294967295 SCRAM iterations"));
}

#[test]
fn a_salted_password_is_given_up_when_its_time_or_the_server_ends() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
    let count = 2 * MIN_SCRAM_ITERATIONS;
    let salted = |conn: &PgConn, until| conn.derive("pencil", b"salt", count, until);
    let (now, later) = (Instant::now(), Instant::now() + 2 * WAIT);
    assert!(salted(&conn, later).is_some());
    assert!(salted(&conn, now).is_none());
    let stop = Arc::new(Signal::default());
    stop.raise();
    conn.stop = Some(stop);
    assert!(salted(&conn, later).is_none());
}

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn read_message(socket: &mut std::net::TcpStream) -> Vec<u8> {
    let mut head = [0u8; 5];
    socket.read_exact(&mut head).unwrap();
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let mut body = vec![0; length as usize - 4];
    socket.read_exact(&mut body).unwrap();
    body
}

#[test]
fn the_next_connection_uses_the_salted_password_of_the_last() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let mut socket = onetdns_core::test_sockets::deadline_accept(&listener);
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).unwrap();
            let mut startup = vec![0; u32::from_be_bytes(length) as usize - 4];
            socket.read_exact(&mut startup).unwrap();
            let offer = [&10u32.to_be_bytes()[..], b"SCRAM-SHA-256\0\0"].concat();
            socket.write_all(&message(b'R', &offer)).unwrap();
            let first = String::from_utf8(read_message(&mut socket)).unwrap();
            let (_, nonce) = first.split_once("r=").unwrap();
            let salt = format!("r={nonce}x,s=c2FsdA==,i=4096");
            let ask = [&11u32.to_be_bytes()[..], salt.as_bytes()].concat();
            socket.write_all(&message(b'R', &ask)).unwrap();
            read_message(&mut socket);
        }
    });
    let url = format!("postgres://dns:pencil@127.0.0.1:{port}/zones");
    let mut source = PostgresZoneSource::from_url(&url, "zones").unwrap();
    assert!(source.connect().is_err());
    let hash = source.salted.as_ref().unwrap().hash.clone();
    source.password = "eraser".to_string().into();
    assert!(source.connect().is_err());
    assert_eq!(source.salted.unwrap().hash, hash);
    server.join().unwrap();
}

#[test]
fn a_server_that_asks_for_too_few_iterations_is_refused() {
    let first = |count: u32| parse_server_first(&format!("r=abc,s=c2FsdA==,i={count}"));
    assert!(first(MIN_SCRAM_ITERATIONS - 1).is_err());
    assert!(first(MIN_SCRAM_ITERATIONS).is_ok());
    assert!(first(u32::MAX).is_ok());
}

#[test]
fn server_first_parse() {
    let (r, s, i) = parse_server_first("r=abc123,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").unwrap();
    assert_eq!(r, "abc123");
    assert_eq!(s, "W22ZaJ0SNY7soEsUEjb6gQ==");
    assert_eq!(i, 4096);
}

fn startup_server(reply: Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        let mut length = [0u8; 4];
        socket.read_exact(&mut length).unwrap();
        let mut startup = vec![0; u32::from_be_bytes(length) as usize - 4];
        socket.read_exact(&mut startup).unwrap();
        socket.write_all(&reply).unwrap();
        let mut received = Vec::new();
        let _ = socket.read_to_end(&mut received);
        received
    });
    (port, server)
}

#[test]
fn the_password_never_goes_out_in_cleartext() {
    let (port, server) = startup_server(vec![b'R', 0, 0, 0, 8, 0, 0, 0, 3]);
    let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
    assert!(conn.startup("dns", "zones", "s3cret-pw").is_err());
    drop(conn);
    let received = server.join().unwrap();
    assert!(
        !received.windows(9).any(|window| window == b"s3cret-pw"),
        "{received:?}"
    );
}

#[test]
fn with_a_password_the_server_must_prove_it_knows_it() {
    const AUTHENTICATED: &[u8] = &[b'R', 0, 0, 0, 8, 0, 0, 0, 0];
    const READY: &[u8] = &[b'Z', 0, 0, 0, 5, b'I'];
    for (reply, password, accepted) in [
        ([AUTHENTICATED, READY].concat(), "s3cret-pw", false),
        (READY.to_vec(), "s3cret-pw", false),
        ([AUTHENTICATED, READY].concat(), "", true),
    ] {
        let (port, server) = startup_server(reply.clone());
        let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
        let result = conn.startup("dns", "zones", password);
        drop(conn);
        server.join().unwrap();
        assert_eq!(
            result.is_ok(),
            accepted,
            "비밀번호 {password:?}, 서버 답 {reply:?}: {result:?}"
        );
    }
}

#[test]
fn authentication_messages_are_held_to_the_lengths_libpq_accepts() {
    let header = |tag: u8, len: usize| {
        let mut out = vec![tag];
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out
    };
    let whole = |tag: u8, len: usize, start: &[u8]| {
        let mut out = header(tag, len);
        out.extend_from_slice(start);
        out.resize(1 + len, 0);
        out
    };
    for (reply, expected) in [
        (
            whole(b'R', AUTH_REQUEST_LEN, &3u32.to_be_bytes()),
            "cleartext",
        ),
        (header(b'R', AUTH_REQUEST_LEN + 1), "libpq"),
        (whole(b'E', AUTH_ERROR_LEN, b"SERROR\0"), "Postgres error"),
        (header(b'E', AUTH_ERROR_LEN + 1), "libpq"),
        (header(b'S', 4), "Expected an authentication request"),
    ] {
        let (port, server) = startup_server(reply);
        let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
        let error = conn.startup("dns", "zones", "s3cret-pw").unwrap_err();
        drop(conn);
        server.join().unwrap();
        assert!(
            error.contains(expected),
            "{expected:?} 오류여야 합니다: {error}"
        );
    }
}

#[test]
fn a_failed_query_leaves_the_connection_ready_for_the_next() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        read_message(&mut socket);
        let mut reply = message(b'E', b"SERROR\0Mfunction sha256 does not exist\0\0");
        reply.extend(message(b'Z', b"I"));
        socket.write_all(&reply).unwrap();
        read_message(&mut socket);
        let mut row = vec![0u8, 2];
        for value in [&b"a.test"[..], b"zone"] {
            row.extend_from_slice(&(value.len() as i32).to_be_bytes());
            row.extend_from_slice(value);
        }
        let mut reply = message(b'D', &row);
        reply.extend(message(b'C', b"SELECT 1\0"));
        reply.extend(message(b'Z', b"I"));
        socket.write_all(&reply).unwrap();
    });
    let mut conn = PgConn::connect("127.0.0.1", port, None).unwrap();
    assert!(rows(&mut conn).is_err());
    assert_eq!(
        rows(&mut conn).unwrap(),
        [("a.test".to_string(), "zone".to_string())],
        "오류 뒤에 남은 ReadyForQuery 를 다음 질의의 답으로 읽었다"
    );
    server.join().unwrap();
}

mod fuzz {
    use super::super::*;
    use onetdns_core::fuzz::{havoc, Rng};

    #[test]
    fn wire_parsers_never_panic_on_malformed_bytes() {
        let mut row = vec![0u8, 2];
        row.extend_from_slice(&5i32.to_be_bytes());
        row.extend_from_slice(b"a.com");
        row.extend_from_slice(&(-1i32).to_be_bytes());

        let first = b"r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";

        let mut rng = Rng::new(0x5047_5351_4C00_0002);
        for index in 0..20_000u32 {
            let bytes = match index % 3 {
                0 => rng.rand_bytes(200),
                1 => havoc(&mut rng, &row),
                _ => havoc(&mut rng, first),
            };
            let _ = parse_data_row(&bytes);
            let _ = parse_server_first(&String::from_utf8_lossy(&bytes));
        }
    }
}
