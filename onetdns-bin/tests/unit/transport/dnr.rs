use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

/// `doh1.example.com.` from the RFC 9463 example.
const ADN: &[u8] = b"\x04doh1\x07example\x03com\x00";
/// alpn h2, port 443, dohpath `/q{?dns}`.
const DOH_PARAMS: &[u8] = b"\x00\x01\x00\x03\x02h2\x00\x03\x00\x02\x01\xbb\x00\x07\x00\x08/q{?dns}";
/// alpn dot, port 853.
const DOT_PARAMS: &[u8] = b"\x00\x01\x00\x04\x03dot\x00\x03\x00\x02\x03\x55";

fn config(listen: &str) -> Config {
    Config::from_toml_str(&format!(
        "ddr_name = \"doh1.example.com\"\ndoh_path = \"/q\"\n{listen}\n\
         tls_self_signed_host = \"doh1.example.com\"\n"
    ))
    .expect("유효한 DDR 설정")
}

fn instance<A>(addrs: Vec<A>) -> Instance<A> {
    Instance {
        priority: 1,
        adn: Box::from(ADN),
        addrs,
        params: Box::from(DOH_PARAMS),
    }
}

#[test]
fn instances_reuse_the_ddr_name_and_parameters() {
    let cfg = config("listen_doh = [\"192.168.1.10:443\"]\nlisten_dot = [\"192.168.1.10:853\"]");
    let source = Source::new(&cfg).expect("ddr_name이 있으면 DNR도 켜짐");
    let lan = Ipv4Addr::new(192, 168, 1, 10);
    let instances = source.instances(&[lan]).unwrap();
    assert_eq!(instances.len(), 2);
    assert_eq!(instances[0], instance(vec![lan]));
    assert_eq!(&*instances[1].params, DOT_PARAMS);
    assert_eq!(instances[1].priority, 3);
}

#[test]
fn nothing_is_announced_without_ddr_name_or_a_reachable_listener() {
    assert!(Source::new(&Config::default()).is_none());

    let lan = Ipv4Addr::new(192, 168, 1, 10);
    for listen in [
        "listen_doh = [\"127.0.0.1:443\"]",
        "listen_doh = [\"192.168.1.20:443\"]",
    ] {
        let source = Source::new(&config(listen)).unwrap();
        assert!(
            source.instances(&[lan]).unwrap().is_empty(),
            "{listen}: 알린 주소에서 받지 않는 리스너는 알리지 않습니다"
        );
    }
    let source = Source::new(&config("listen_doh = [\"0.0.0.0:443\"]")).unwrap();
    assert!(source.instances::<Ipv4Addr>(&[]).unwrap().is_empty());
    for unusable in [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        assert!(
            source.instances(&[unusable]).unwrap().is_empty(),
            "클라이언트가 버리는 {unusable}"
        );
    }
}

#[test]
fn an_announced_address_needs_a_listener_that_takes_it() {
    let lan4 = Ipv4Addr::new(192, 168, 1, 10);
    let other4 = Ipv4Addr::new(192, 168, 1, 11);
    let lan6: Ipv6Addr = "fd00::53".parse().unwrap();

    let exact = Source::new(&config("listen_doh = [\"192.168.1.10:443\"]")).unwrap();
    assert_eq!(exact.instances(&[lan4, other4]).unwrap()[0].addrs, [lan4]);

    let here = |_| true;
    let any4 = Source::new(&config("listen_doh = [\"0.0.0.0:443\"]")).unwrap();
    assert!(any4.instances_where(&[lan6], here).unwrap().is_empty());
    let only_lan4 = |addr| addr == IpAddr::V4(lan4);
    assert_eq!(
        any4.instances_where(&[lan4, other4], only_lan4).unwrap()[0].addrs,
        [lan4]
    );

    // The unspecified IPv6 address takes IPv4 as well.
    let any6 = Source::new(&config("listen_doh = [\"[::]:443\"]")).unwrap();
    assert_eq!(
        any6.instances_where(&[lan6], here).unwrap()[0].addrs,
        [lan6]
    );
    assert_eq!(
        any6.instances_where(&[lan4], here).unwrap()[0].addrs,
        [lan4]
    );
    assert!(any6.instances_where(&[lan4], |_| false).unwrap().is_empty());
}

#[test]
fn only_an_address_this_host_has_counts_as_here() {
    assert!(assigned_here(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    // A documentation address, which no host has.
    assert!(!assigned_here(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
}
