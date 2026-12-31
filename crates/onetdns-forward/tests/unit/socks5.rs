use super::*;

fn proxy() -> Socks5Proxy {
    Socks5Proxy::new("127.0.0.1:1080".parse().unwrap())
}

fn tunnel(proxy: &Socks5Proxy) -> Tunnel {
    Tunnel::to("dns.test", 853, &Arc::new(proxy.clone())).unwrap()
}

fn converse(tunnel: &mut Tunnel, replies: &[&[u8]]) -> Result<Vec<Vec<u8>>, ForwardError> {
    let (mut out, mut said) = (Vec::new(), Vec::new());
    for (index, reply) in replies.iter().enumerate() {
        for (at, byte) in reply.iter().enumerate() {
            let open = tunnel.receive(&[*byte], &mut out)?;
            let whole = at + 1 == reply.len();
            assert_eq!(open, whole && index + 1 == replies.len());
            assert!(whole || out.is_empty(), "덜 온 답에 대답했습니다");
        }
        said.push(std::mem::take(&mut out));
    }
    Ok(said)
}

const CONNECT_TO_DNS_TEST: [u8; 15] = *b"\x05\x01\x00\x03\x08dns.test\x03\x55";
const OPENED: [u8; 10] = [5, 0, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0];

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
        connect_request("dns.test", 853).unwrap(),
        CONNECT_TO_DNS_TEST
    );
    assert!(connect_request(&"a".repeat(MAX_FIELD_LEN), 443).is_some());
    assert!(connect_request(&"a".repeat(MAX_FIELD_LEN + 1), 443).is_none());
    assert!(connect_request("", 443).is_none());
}

#[test]
fn a_tunnel_opens_once_the_whole_reply_has_come() {
    let named = [&[5, 0, 0, ATYP_DOMAIN, 5][..], b"proxy", &[0; 2]].concat();
    let over_ipv6 = [&[5, 0, 0, ATYP_IPV6][..], &[0; 16 + 2]].concat();
    for opened in [&OPENED[..], &over_ipv6, &named] {
        let mut tunnel = tunnel(&proxy());
        let mut greeting = Vec::new();
        tunnel.begin(&mut greeting);
        assert_eq!(greeting, [5, 1, NO_AUTHENTICATION]);
        let said = converse(&mut tunnel, &[&[5, 0], opened]).unwrap();
        assert_eq!(said, [&CONNECT_TO_DNS_TEST[..], &[]]);
    }
}

#[test]
fn a_proxy_with_credentials_is_asked_only_with_them() {
    let proxy = proxy().with_credentials("user", SecretString::from("hunter2"));
    let mut tunnel = tunnel(&proxy);
    let mut greeting = Vec::new();
    tunnel.begin(&mut greeting);
    assert_eq!(greeting, [5, 1, USERNAME_PASSWORD]);
    let said = converse(&mut tunnel, &[&[5, 2], &[1, 0], &OPENED]).unwrap();
    assert_eq!(
        said,
        [&b"\x01\x04user\x07hunter2"[..], &CONNECT_TO_DNS_TEST, &[]]
    );
}

#[test]
fn a_refusal_names_the_reason_without_the_password() {
    let open = proxy();
    let locked = proxy().with_credentials("user", SecretString::from("hunter2"));
    let refusals: [(&Socks5Proxy, &[&[u8]], &str); 9] = [
        (&open, &[&[4]], "something other than SOCKS5"),
        (&open, &[&[5, 0xff]], "requires a user name and password"),
        (&locked, &[&[5, 0xff]], "does not accept user name"),
        (&open, &[&[5, 2]], "was not offered"),
        (&locked, &[&[5, 0]], "was not offered"),
        (
            &locked,
            &[&[5, 2], &[1, 1]],
            "rejected the user name or password",
        ),
        (&open, &[&[5, 0], &[4]], "something other than SOCKS5"),
        (&open, &[&[5, 0], &[5, 4]], "host unreachable"),
        (&open, &[&[5, 0], &[5, 0, 0, 9]], "unknown address type"),
    ];
    for (proxy, replies, reason) in refusals {
        let error = converse(&mut tunnel(proxy), replies)
            .unwrap_err()
            .to_string();
        assert!(error.contains(reason), "{error}");
        assert!(
            !error.contains("hunter2") && !error.contains("user@"),
            "{error}"
        );
    }
    assert!(!format!("{locked:?}").contains("hunter2"));
    assert!(!locked.to_string().contains("user"));
}

#[test]
fn a_proxy_that_says_more_than_it_was_asked_is_refused() {
    let mut tunnel = tunnel(&proxy());
    let early = tunnel.receive(&[&[5, 0][..], &OPENED].concat(), &mut Vec::new());
    let error = early.unwrap_err().to_string();
    assert!(error.contains("more than one reply"), "{error}");
}

#[test]
fn what_the_protocol_cannot_carry_makes_no_tunnel() {
    let long = "u".repeat(MAX_FIELD_LEN + 1);
    let cannot = [
        ("", "p", "dns.test"),
        (&long, "p", "dns.test"),
        ("u", "", "dns.test"),
        ("u", &long, "dns.test"),
        ("u", "p", &long),
    ];
    for (user, password, host) in cannot {
        let proxy = proxy().with_credentials(user, SecretString::from(password));
        assert!(Tunnel::to(host, 853, &Arc::new(proxy)).is_err());
    }
    let longest = &long[1..];
    let proxy = proxy().with_credentials(longest, SecretString::from(longest));
    assert!(Tunnel::to(longest, 853, &Arc::new(proxy)).is_ok());
}
