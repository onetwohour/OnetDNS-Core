use super::{add_upstream, upstream_entry};

#[test]
fn an_address_has_one_spelling() {
    assert_eq!(upstream_entry(" 2001:DB8:0::1 ").unwrap(), "2001:db8::1");
    assert_eq!(
        upstream_entry("tls://dns.example#Name").unwrap(),
        "tls://dns.example#Name"
    );
    assert!(upstream_entry("dns.example").is_err());
}

#[test]
fn adding_an_upstream_leaves_the_other_list_as_written() {
    let text = "upstreams = [\n  \"192.0.2.1\", # 사내\n]\nupstream_urls = [\"tls://192.0.2.2\"] # 암호화\n";
    let added = add_upstream(text, "https://192.0.2.3/dns-query").unwrap();
    assert!(added.contains("\"192.0.2.1\", # 사내"), "{added}");
    let added = add_upstream(text, "192.0.2.4").unwrap();
    assert!(added.contains("# 암호화"), "{added}");

    let defaults = add_upstream("", "192.0.2.4").unwrap();
    let cfg = onetdns_config::Config::from_toml_str(&defaults).unwrap();
    assert_eq!(
        cfg.upstream_urls,
        onetdns_config::Config::default().upstream_urls,
        "기본 암호화 서버 목록을 잃었습니다"
    );
}
