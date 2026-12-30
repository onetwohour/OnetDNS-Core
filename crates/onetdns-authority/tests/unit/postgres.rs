use super::*;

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

/// -1 must read as NULL.
#[test]
fn data_row_parse() {
    let mut body = Vec::new();
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&3i32.to_be_bytes());
    body.extend_from_slice(b"abc");
    body.extend_from_slice(&(-1i32).to_be_bytes());
    let [origin, zone] = parse_data_row(&body).unwrap();
    assert_eq!(origin.as_deref(), Some("abc"));
    assert_eq!(zone, None);
}

#[test]
fn every_message_is_taken_from_the_budget_before_its_body_is_read() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(&[b'N', 0, 0, 0, 4].repeat(3)).unwrap();
        socket.write_all(&[b'D', 0x7f, 0xff, 0xff, 0xff]).unwrap();
        let _ = socket.read(&mut [0; 1]);
    });
    let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(10)).unwrap();
    conn.budget = 12;
    assert!(conn.recv().is_ok());
    assert!(conn.recv().is_ok());
    let error = conn.recv().unwrap_err();
    assert!(
        error.contains("size limit"),
        "헤더도 예산에서 빼야 합니다: {error}"
    );
    conn.budget = 1 << 20;
    let error = conn.recv().unwrap_err();
    assert!(
        error.contains("size limit"),
        "본문을 기다리기 전에 거부해야 합니다: {error}"
    );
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

/// The RFC 7677 vector, both the proof and the server signature.
#[test]
fn pbkdf2_rfc7677_vector() {
    let salt = b64_decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
    let salted = pbkdf2_sha256(b"pencil", &salt, 4096);
    let client_key = hmac_sha256(&salted, b"Client Key");
    let stored_key = sha256(&client_key);
    let auth_message = "n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    let client_sig = hmac_sha256(&stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = client_key
        .iter()
        .zip(client_sig.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    assert_eq!(
        b64_encode(&proof),
        "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
    );

    let server_key = hmac_sha256(&salted, b"Server Key");
    let server_sig = hmac_sha256(&server_key, auth_message.as_bytes());
    assert_eq!(
        b64_encode(&server_sig),
        "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
    );
}

#[test]
fn server_first_parse() {
    let (r, s, i) = parse_server_first("r=abc123,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").unwrap();
    assert_eq!(r, "abc123");
    assert_eq!(s, "W22ZaJ0SNY7soEsUEjb6gQ==");
    assert_eq!(i, 4096);
}

/// Answers the startup message with `reply`, then returns what the client sent after it.
fn startup_server(reply: Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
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
    let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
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
        let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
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
/// Refused ones carry only their header: the length alone must refuse them.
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
        let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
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
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let message = |tag: u8, body: &[u8]| {
            let mut out = vec![tag];
            out.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
            out.extend_from_slice(body);
            out
        };
        let read_query = |socket: &mut std::net::TcpStream| {
            let mut head = [0u8; 5];
            socket.read_exact(&mut head).unwrap();
            let mut body =
                vec![0; u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize - 4];
            socket.read_exact(&mut body).unwrap();
        };
        read_query(&mut socket);
        let mut reply = message(b'E', b"SERROR\0Mfunction sha256 does not exist\0\0");
        reply.extend(message(b'Z', b"I"));
        socket.write_all(&reply).unwrap();
        read_query(&mut socket);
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
    let mut conn = PgConn::connect("127.0.0.1", port, Duration::from_secs(2)).unwrap();
    assert!(conn.simple_query("SELECT 1").is_err());
    assert_eq!(
        conn.simple_query("SELECT 2").unwrap(),
        [("a.test".to_string(), "zone".to_string())],
        "오류 뒤에 남은 ReadyForQuery 를 다음 질의의 답으로 읽었다"
    );
    server.join().unwrap();
}

/// Panic sweep for the wire parsers, which the integration sweep cannot reach.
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
