use super::*;

#[test]
/// With IPv4 off and no hints, IPv4 roots would leave recursion nowhere to start.
fn the_built_in_roots_follow_the_address_family() {
    let roots = |toml: &str| {
        recursor_roots(&Config::from_toml_str(&format!("backend = \"recurse\"\n{toml}")).unwrap())
    };
    let ip6_only = roots("do_ip4 = false\n");
    assert_eq!(ip6_only.len(), 13);
    assert!(
        ip6_only.iter().all(SocketAddr::is_ipv6),
        "IPv6 전용 설정에 IPv4 루트가 들어 있습니다"
    );
    assert!(roots("").iter().all(SocketAddr::is_ipv4));
    assert!(roots("prefer_ip6 = true\n").iter().all(SocketAddr::is_ipv6));
}
