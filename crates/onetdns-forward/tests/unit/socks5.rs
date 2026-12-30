use super::*;
use std::net::TcpListener;
use std::time::Duration;

use onetdns_core::test_sockets::deadline_accept;

#[test]
fn connect_request_sends_addresses_as_addresses_and_names_as_names() {
    assert_eq!(
        connect_request("192.0.2.1", 853).unwrap(),
        [5, 1, 0, ATYP_IPV4, 192, 0, 2, 1, 0x03, 0x55]
    );
    let v6 = connect_request("2001:db8::1", 443).unwrap();
    assert_eq!(v6[3], ATYP_IPV6);
    assert_eq!(v6.len(), 4 + 16 + 2);
    assert_eq!(
        connect_request("dns.test", 443).unwrap(),
        [
            &[5, 1, 0, ATYP_DOMAIN, 8][..],
            b"dns.test",
            &443u16.to_be_bytes()
        ]
        .concat()
    );
    assert!(connect_request(&"a".repeat(MAX_FIELD_LEN), 443).is_some());
    assert!(connect_request(&"a".repeat(MAX_FIELD_LEN + 1), 443).is_none());
    assert!(connect_request("", 443).is_none());
}

#[test]
/// The TLS handshake starts right after the reply, so a bound address left unread would be
/// taken for the server's first TLS record.
fn the_whole_reply_is_consumed_for_every_address_type() {
    let proxy = Socks5Proxy::new("127.0.0.1:1080".parse().unwrap());
    for reply in [
        [&[5, 0, 0, ATYP_IPV4][..], &[0; 4 + 2]].concat(),
        [&[5, 0, 0, ATYP_IPV6][..], &[0; 16 + 2]].concat(),
        [&[5, 0, 0, ATYP_DOMAIN, 5][..], b"proxy", &[0; 2]].concat(),
    ] {
        let mut stream = [&reply[..], b"next"].concat();
        let mut reader = &stream[..];
        read_reply(&mut reader, &proxy).unwrap();
        assert_eq!(reader, b"next");
        stream.truncate(reply.len() - 1);
        assert!(read_reply(&mut &stream[..], &proxy).is_err());
    }
}

#[test]
fn a_refusal_names_the_reason_without_the_password() {
    let proxy = Socks5Proxy::new("127.0.0.1:1080".parse().unwrap())
        .with_credentials("user", SecretString::from("hunter2"));
    let error = read_reply(&mut &[5, 4, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0][..], &proxy)
        .unwrap_err()
        .to_string();
    assert!(error.contains("host unreachable"), "{error}");
    assert!(!format!("{proxy:?}").contains("hunter2"));
    assert!(!proxy.to_string().contains("user"));
}

#[test]
fn credentials_the_protocol_cannot_carry_fail_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = Socks5Proxy::new(listener.local_addr().unwrap())
        .with_credentials("u".repeat(MAX_FIELD_LEN + 1), SecretString::from("p"));
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(connect(&proxy, "dns.test", 853, deadline).is_err());
    listener.set_nonblocking(true).unwrap();
    assert!(
        listener.accept().is_err(),
        "connected to the proxy with credentials it could not send"
    );
}

#[test]
fn a_silent_proxy_times_out_at_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = Socks5Proxy::new(listener.local_addr().unwrap());
    let held = std::thread::spawn(move || deadline_accept(&listener));
    let started = Instant::now();
    let result = connect(
        &proxy,
        "dns.test",
        853,
        started + Duration::from_millis(300),
    );
    assert_eq!(result.err(), Some(ForwardError::Timeout));
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(held.join());
}
