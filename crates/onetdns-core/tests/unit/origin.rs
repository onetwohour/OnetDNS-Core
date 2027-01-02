use super::HttpsOrigin;

#[test]
fn origins_are_normalized_the_way_browsers_send_them() {
    let origin = HttpsOrigin::parse("HTTPS://Admin.Example.com:443").unwrap();
    assert_eq!(origin.to_string(), "https://admin.example.com");
    assert!(origin.matches_origin("https://admin.example.com"));
    assert!(origin.matches_host("admin.example.com"));
    assert!(origin.matches_host("ADMIN.example.com:443"));
    assert!(!origin.matches_host("admin.example.com:8443"));
    assert!(!origin.matches_origin("http://admin.example.com"));

    let ported = HttpsOrigin::parse("https://[::1]:8443").unwrap();
    assert!(ported.matches_host("[::1]:8443"));
    assert!(!ported.matches_host("[::1]"));

    let spelled = HttpsOrigin::parse("https://[0:0:0:0:0:0:0:1]:8443").unwrap();
    assert_eq!(spelled, ported);
    assert!(spelled.matches_host("[::1]:8443"));
    assert!(ported.matches_origin("https://[0::1]:8443"));
    assert!(HttpsOrigin::parse("https://[2001:DB8::A]")
        .unwrap()
        .matches_host("[2001:db8::a]"));
}

#[test]
fn anything_but_a_bare_https_origin_is_rejected() {
    for value in [
        "http://admin.example.com",
        "https://admin.example.com/",
        "https://admin.example.com/dashboard",
        "https://user@admin.example.com",
        "https://admin.example.com?x=1",
        "https://admin.example.com:0",
        "https://admin.example.com:70000",
        "https://",
        "https://-bad.example.com",
        "https://a[b.example.com",
        "https://a`b.example.com",
        "https://a{b.example.com",
        "https://admin.example.com:+443",
        "https://admin.example.com:44:",
        "admin.example.com",
    ] {
        assert!(HttpsOrigin::parse(value).is_none(), "{value}");
    }
}
